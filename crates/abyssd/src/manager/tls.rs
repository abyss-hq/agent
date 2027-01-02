use super::*;

impl Manager {
    pub(super) async fn retire_edge(&mut self) {
        self.live.tls_identity = None;
        if let Some(tls) = self.live.tls.take() {
            if let Some(shared) = &self.live.shared {
                shared.serve_edge(None);
            }
            tls.retire().await;
        }
    }

    pub(super) async fn prepare_edge(&mut self, node: &SnapshotNode) -> Result<()> {
        let identity = config::names(node, self.opts.acme_directory.is_some());
        let needed = node.edge.is_some() || !identity.1.is_empty();
        if !needed && !config::uses_port(node, self.opts.edge_port, &self.live) {
            self.retire_edge().await;
            if let Some(shared) = self.live.shared.take() {
                shared.stop().await;
            }
            return Ok(());
        }
        // Bind before starting ACME. Otherwise a service already using this
        // port would receive the CA's requests for the agent's domains.
        if self.live.shared.is_none() {
            self.live.shared = Some(shared::Shared::bind(self.addr(self.opts.edge_port)).await?);
        }
        if !needed {
            self.retire_edge().await;
            return Ok(());
        }
        let result = self.configure_edge(identity).await;
        if result.is_err() {
            self.retire_edge().await;
        }
        result
    }

    async fn configure_edge(&mut self, identity: TlsIdentity) -> Result<()> {
        let (hosts, certs) = &identity;
        let names: Vec<_> = hosts.iter().cloned().collect();
        let extra = certs.iter().cloned().collect();
        if hosts.is_empty() && certs.is_empty() {
            self.retire_edge().await;
        } else if let Some(tls) = &self.live.tls {
            tls.replace_bearer(self.credentials()?.bearer)?;
            if self.live.tls_identity.as_ref() == Some(&identity) {
                return Ok(());
            }
            if self.opts.acme_directory.is_some() {
                tls.replace_managed_hosts(names, extra).await?;
            } else {
                let (chain, key) = pem(&self.state)?;
                tls.replace_hosts(&names, &chain, &key)?;
            }
        } else {
            let panel = self.panel.clone().context("domains require enrollment")?;
            let credentials = self.credentials()?;
            let tls = if let Some(directory) = &self.opts.acme_directory {
                EdgeService::acme(
                    panel,
                    credentials.bearer,
                    names,
                    extra,
                    self.state.clone(),
                    directory.clone(),
                )?
            } else {
                let (chain, key) = pem(&self.state)?;
                let cfg = EdgeConfig::new(
                    self.addr(self.opts.edge_port),
                    names,
                    chain,
                    key,
                    credentials.url,
                    credentials.bearer,
                );
                EdgeService::with_client(cfg, panel)?
            };
            self.live.shared.as_ref().unwrap().serve_edge(Some(tls.clone()));
            self.live.tls = Some(tls);
        }
        if let Some(directory) = &self.opts.acme_directory {
            let _guard = self.state.lock()?;
            self.check_identity()?;
            let keep = hosts.union(certs).cloned().collect();
            if abyss_node::edge::retain_certificates(&self.state, directory, &keep).is_err() {
                eprintln!("cannot remove retired domain certificates");
            }
        }
        self.live.tls_identity = Some(identity);
        Ok(())
    }

    pub(super) async fn ensure_certificates(&mut self) -> Result<()> {
        let unmanaged = self.opts.acme_directory.is_none();
        let mut failed = false;
        // The files may be in the middle of a renewal. Whatever already works
        // keeps its certificate until a later tick can load a valid pair.
        let mut stale = false;
        if unmanaged
            && let (Some(tls), Some((hosts, ..))) = (&self.live.tls, &self.live.tls_identity)
            && let Some(host) = hosts.first()
        {
            let hosts: Vec<_> = hosts.iter().cloned().collect();
            stale = !pem(&self.state).is_ok_and(|(cert, key)| {
                tls.certificate(host).is_some_and(|(current, _)| current == cert)
                    || tls.replace_hosts(&hosts, &cert, &key).is_ok()
            });
        }
        for q in self.live.quic.values_mut().filter(|q| !q.name.is_empty()) {
            let pair = if unmanaged {
                pem(&self.state).ok()
            } else {
                self.live.tls.as_ref().and_then(|tls| tls.certificate(&q.name))
            };
            let updated = match pair {
                Some((cert, key)) => q.update(&self.accounts, self.opts.listen, cert, key).await.is_ok(),
                None if unmanaged => false,
                None => {
                    // ACME withdrew the identity, for example after it expired.
                    if let Some(server) = q.server.take() {
                        server.shutdown().await;
                    }
                    q.fingerprint.clear();
                    true
                }
            };
            failed |= !updated && q.server.is_none();
            stale |= !updated && q.server.is_some();
        }
        if stale && !self.live.stale {
            eprintln!("cannot update the TLS certificate, keeping the current one");
        }
        self.live.stale = stale;
        ensure!(!failed, "cannot start named Hysteria listener");
        Ok(())
    }
}

fn pem(state: &StateDir) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        state.read("tls.pem")?.context("missing tls.pem in state directory")?,
        state.read("tls.key")?.context("missing tls.key in state directory")?,
    ))
}

impl Quic {
    async fn update(&mut self, accounts: &Accounts, listen: IpAddr, cert: Vec<u8>, key: Vec<u8>) -> Result<()> {
        let (hash, _) = Hysteria::fingerprints(&cert)?;
        if let Some(server) = &self.server {
            if hash != self.fingerprint {
                server.replace_named(&cert, &key, &self.name)?;
            }
        } else {
            self.server = Some(
                Hysteria::bind_named(
                    SocketAddr::new(listen, self.port),
                    accounts.clone(),
                    cert,
                    key,
                    &self.name,
                )
                .await?,
            );
        }
        self.fingerprint = hash;
        Ok(())
    }
}
