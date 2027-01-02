//! Reconcile physical listeners independently. Retire all obsolete sockets
//! before opening replacements, including when two profiles swap ports.
use super::*;
use std::collections::BTreeSet;

fn serve(hub: &Relay) -> RelayHandler {
    let hub = hub.clone();
    Arc::new(move |stream| {
        let hub = hub.clone();
        Box::pin(async move { Ok(hub.serve(stream).await?) })
    })
}

impl Manager {
    pub(super) async fn stop_primary(&mut self) {
        let relay = self.live.relay.take_if(|_| self.live.websocket.is_none());
        let server = self.live.primary.take();
        self.stop_listener(server, relay).await;
    }

    pub(super) async fn stop_websocket(&mut self) {
        let server = self.live.websocket.take();
        let relay = self.live.relay.take_if(|_| server.is_some());
        self.stop_listener(server, relay).await;
    }

    async fn stop_listener(&mut self, server: Option<Server>, relay: Option<Relay>) {
        if let Some(r) = &relay {
            r.shutdown();
        }
        if let Some(s) = server {
            s.shutdown().await;
        }
        if let Some(r) = relay {
            self.relay_bytes += r.take_usage();
        }
    }

    pub(super) async fn retire(&mut self, node: &SnapshotNode) {
        let Some(previous) = self.live.shape.as_ref() else {
            return;
        };
        let keep_primary = config::same_primary(previous, node, self.opts.edge_port)
            && self.live.primary.as_ref().is_some_and(Server::is_running);
        let keep_websocket =
            config::same_websocket(previous, node) && self.live.websocket.as_ref().is_some_and(Server::is_running);
        let keep: BTreeSet<_> = node
            .inbound
            .iter()
            .flat_map(|i| &i.profiles)
            .filter(|p| config::same_profile(previous, node, p))
            .map(|p| p.id.as_str())
            .collect();
        let forwards: BTreeSet<_> = config::forwards(node)
            .filter(|f| config::forwards(previous).any(|old| config::same_path(&old, f)))
            .map(|f| f.id)
            .collect();
        if !keep_primary {
            self.stop_primary().await;
        } else if let Some(primary) = &self.live.primary {
            primary.set_exit(node.inbound.as_ref().is_some_and(|i| !i.paused));
            primary.set_profiles(self.shared_transports(node));
        }
        if !keep_websocket {
            self.stop_websocket().await;
        } else if let Some(server) = &self.live.websocket {
            server.set_exit(config::guest(node).is_some_and(|g| !g.paused));
        }
        let stopped = |id: &String, s: &mut Server| !keep.contains(id.as_str()) || !s.is_running();
        for (_, server) in self.live.profiles.extract_if(.., stopped) {
            server.shutdown().await;
        }
        let stopped = |id: &String, q: &mut Quic| {
            !keep.contains(id.as_str()) || q.server.as_ref().is_some_and(|s| !s.is_running())
        };
        for (_, q) in self.live.quic.extract_if(.., stopped) {
            if let Some(server) = q.server {
                server.shutdown().await;
            }
        }
        let stopped = |id: &String, f: &mut Forwarder| !forwards.contains(id) || f.is_finished();
        for (_, f) in self.live.forward.extract_if(.., stopped) {
            if let Ok(traffic) = f.shutdown().await {
                self.forwarded += traffic;
            }
        }
    }

    async fn listen(&self, listener: Listener, port: u16) -> Result<Server> {
        if port == self.opts.edge_port {
            let shared = self.live.shared.as_ref().context("shared TCP port unavailable")?;
            listener.serve_incoming(self.addr(port), shared.register())
        } else {
            listener.bind(self.addr(port)).await
        }
    }

    fn exit(&self, transport: Transport, reality: &Reality) -> Listener {
        match transport {
            Transport::WebSocket { path } => Listener::websocket(path, self.accounts.clone()),
            transport => {
                let mut listener = Listener::new(reality.clone(), self.accounts.clone());
                listener.transport = transport;
                listener
            }
        }
    }

    /// What the primary listener carries besides its own transport. A snapshot
    /// with an unknown one or two that overlap has been refused before.
    fn shared_transports(&self, node: &SnapshotNode) -> Vec<Transport> {
        config::shared(node, self.opts.edge_port)
            .map(|p| &p.transport)
            .filter_map(|t| transport(&t.kind, &t.service_name, &t.path, &t.mode).ok())
            .collect()
    }

    async fn primary(&mut self, node: &SnapshotNode, reality: &Reality, devices: Vec<[u8; 32]>) -> Result<()> {
        if !config::primary(node, self.opts.edge_port) {
            return Ok(());
        }
        let settings = config::reality_relay(node);
        if self.live.primary.is_some() {
            if let Some(relay) = self.live.relay.as_ref().filter(|_| settings.is_some()) {
                relay.set_devices(devices);
            }
            return Ok(());
        }
        let (mut listener, port) = if let Some(inbound) = &node.inbound {
            let t = &inbound.transport;
            let transport = transport(&t.kind, &t.service_name, &t.path, &t.mode)?;
            (self.exit(transport, reality), inbound.port)
        } else {
            let port = settings.context("missing relay")?.port;
            (self.exit(Transport::Tcp, reality), port)
        };
        listener.exit = node.inbound.as_ref().is_some_and(|i| !i.paused);
        listener.profiles = self.shared_transports(node);
        let mut relay = None;
        if let Some(r) = settings {
            let hub = self.hub(abyss_relay::Transport::Reality, r, devices)?;
            if let Some(w) = &r.watch {
                hub.watch_or_retry(self.opts.listen, w.from, w.to, r.s4.try_into()?)
                    .await?;
            }
            listener.relay = Some((r.uuid.parse()?, serve(&hub)));
            relay = Some(hub);
        }
        let server = self.listen(listener, port).await?;
        self.live.primary = Some(server);
        if settings.is_some() {
            self.live.relay = relay;
        }
        Ok(())
    }

    fn hub(&self, transport: abyss_relay::Transport, r: &api::Relay, devices: Vec<[u8; 32]>) -> Result<Relay> {
        let key = self.live.link.context("link.key")?;
        Ok(Relay::new(transport, key, decode_key(&r.token)?, devices)?)
    }

    async fn websocket(&mut self, node: &SnapshotNode, r: &api::Relay, devices: Vec<[u8; 32]>) -> Result<()> {
        if let Some(hub) = self.live.relay.as_ref().filter(|_| self.live.websocket.is_some()) {
            hub.set_devices(devices);
            return Ok(());
        }
        let hub = self.hub(abyss_relay::Transport::WebSocket, r, devices)?;
        let guest = config::guest(node);
        let path = guest
            .as_ref()
            .map_or_else(|| format!("/{}", r.uuid), |g| g.path.to_owned());
        let mut listener = Listener::websocket(path, self.accounts.clone());
        listener.exit = guest.is_some_and(|g| !g.paused);
        listener.relay = Some((r.uuid.parse()?, serve(&hub)));
        self.live.websocket = Some(self.listen(listener, r.port).await?);
        self.live.relay = Some(hub);
        Ok(())
    }

    async fn profile(&mut self, p: &api::Profile, reality: &Reality, node: &str) -> Result<()> {
        let t = &p.transport;
        if t.kind != "hysteria2" {
            if !self.live.profiles.contains_key(&p.id) {
                let transport = transport(&t.kind, &t.service_name, &t.path, &t.mode)?;
                let listener = self.exit(transport, reality);
                let server = self.listen(listener, p.port).await?;
                self.live.profiles.insert(p.id.clone(), server);
            }
            return Ok(());
        }
        if self.live.quic.contains_key(&p.id) {
            return Ok(());
        }
        let mut q = Quic {
            port: p.port,
            name: t.server_name.clone(),
            server: None,
            fingerprint: String::new(),
        };
        if q.name.is_empty() {
            let (cert, key) = {
                let _guard = self.state.lock()?;
                self.check_identity()?;
                keys::certificate(&self.state, node, || Hysteria::self_signed("localhost"))?
            };
            let (sha256, key_sha256) = Hysteria::fingerprints(&cert)?;
            self.live.inbound.certificate = Some(api::ReportCertificate { sha256, key_sha256 });
            q.server = Some(Hysteria::bind(self.addr(p.port), self.accounts.clone(), cert, key).await?);
        }
        self.live.quic.insert(p.id.clone(), q);
        Ok(())
    }

    async fn forward(&mut self, f: api::ForwardPath, own: &[IpAddr]) -> Result<()> {
        if self.live.forward.contains_key(&f.id) {
            return Ok(());
        }
        let proto = match f.network.as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => bail!("unknown forwarding protocol"),
        };
        let mut cfg = ForwardConfig::new(proto, self.addr(f.port), f.upstream.address, f.upstream.port);
        cfg.own = own.to_vec();
        cfg.allow_private = self.opts.lab_private;
        let server = if proto == Protocol::Tcp && f.port == self.opts.edge_port {
            let shared = self.live.shared.as_ref().context("shared TCP port unavailable")?;
            Forwarder::start_incoming(cfg, shared.register()).await?
        } else {
            Forwarder::start(cfg).await?
        };
        self.live.forward.insert(f.id, server);
        Ok(())
    }

    /// Let the HTTPS port lead to the paths that are open now.
    fn lead_by_name(&self, node: &SnapshotNode) {
        let Some(shared) = &self.live.shared else { return };
        let mut names = shared::Names::new();
        for path in config::forwards(node) {
            if let Some(queue) = self.live.forward.get(&path.id).and_then(Forwarder::queue) {
                names.extend(config::names_of(node, &path).map(|name| (name.clone(), queue.clone())));
            }
        }
        shared.lead(names);
    }

    /// Whether the HTTPS port leads to this path by all of its names.
    pub(super) fn is_led_by_name(&self, path: &api::ForwardPath) -> bool {
        let Some(shared) = &self.live.shared else { return false };
        !path.server_names.is_empty() && path.server_names.iter().all(|name| shared.leads(name))
    }

    pub(super) async fn activate(&mut self, node: &SnapshotNode, own: &[IpAddr], devices: Vec<[u8; 32]>) -> Result<()> {
        let mut failed = vec![];
        if self.prepare_edge(node).await.is_err() {
            failed.push(self.opts.edge_port);
        }
        if let Some(r) = config::websocket_relay(node).filter(|_| self.live.link.is_some())
            && self.websocket(node, r, devices.clone()).await.is_err()
        {
            failed.push(r.port);
        }
        if let Some(reality) = self.live.reality.clone() {
            if self.primary(node, &reality, devices).await.is_err() {
                let port = node
                    .inbound
                    .as_ref()
                    .map(|i| i.port)
                    .or_else(|| node.relay.as_ref().map(|r| r.port));
                failed.extend(port);
            }
            let profiles = node.inbound.iter().flat_map(|i| &i.profiles);
            for p in profiles.filter(|p| config::is_own(node, &p.id)) {
                if self.profile(p, &reality, &node.id).await.is_err() {
                    failed.push(p.port);
                }
            }
        }
        if self.ensure_certificates().await.is_err() {
            failed.extend(self.live.quic.values().filter(|q| q.server.is_none()).map(|q| q.port));
        }
        for f in config::forwards(node) {
            let port = f.port;
            if self.forward(f, own).await.is_err() {
                failed.push(port);
            }
        }
        self.lead_by_name(node);
        failed.sort_unstable();
        failed.dedup();
        let pending = self.live.quic.values().any(|q| q.server.is_none());
        self.live.error = if !failed.is_empty() {
            format!(
                "cannot start listener on port(s) {}",
                failed.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
            )
        } else if pending {
            "waiting for TLS certificate".into()
        } else {
            String::new()
        };
        ensure!(failed.is_empty(), "{}", self.live.error);
        Ok(())
    }
}
