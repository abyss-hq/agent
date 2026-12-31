//! The Durable Object. All devices of a network have to meet in one place, and
//! no other part of a Worker keeps a connection or a number between requests.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use abyss_protocol::Snapshot;
use abyss_relay::Relay;
use abyss_wire::{Key, vless};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncWrite, sync::Mutex};
use tokio_util::{bytes::Bytes, io::StreamReader};
use uuid::Uuid;
use worker::{
    Delay, DurableObject, Env, Request, Response, ResponseBuilder, State, Stub, WebSocket, WebSocketPair,
    WebsocketEvent, durable_object, js_sys::Date, wasm_bindgen, web_sys::BinaryType,
};

use crate::{
    Machine, relay_credential,
    runtime::{Panel, is_websocket},
};

/// How long devices that connect at once share one answer of the panel.
const FRESH: f64 = 5_000.0;
/// A device must not wait for a panel that has just not answered.
const RETRY: f64 = 30_000.0;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

const CONFIG: &str = "config";
const LINK_KEY: &str = "link.key";

/// One object for the Worker. `ABYSS_LOCATION` has an effect only on the first
/// call, an object stays where it was created.
pub(crate) fn stub(env: &Env) -> Option<Stub> {
    let namespace = env.durable_object("ABYSS_RELAY").ok()?;
    match env.var("ABYSS_LOCATION") {
        Ok(hint) => namespace.get_by_name_with_location_hint("relay", &hint.to_string()),
        Err(_) => namespace.get_by_name("relay"),
    }
    .ok()
}

#[derive(Serialize, Deserialize)]
struct LinkKey {
    node_id: String,
    private_key: Key,
}

struct Agent {
    machine: Machine,
    restored: bool,
    /// When to ask the panel again.
    due: f64,
    /// A report is repeated as it was, the panel counts it once.
    unsent: Option<Vec<u8>>,
}

#[durable_object(fetch)]
pub struct RelayObject {
    state: State,
    env: Env,
    agent: Mutex<Agent>,
}

impl DurableObject for RelayObject {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            agent: Mutex::new(Agent {
                machine: Machine::new(seconds()),
                restored: false,
                due: 0.0,
                unsent: None,
            }),
        }
    }

    /// A WebSocket is a device. Everything else is the clock of the Worker.
    async fn fetch(&self, req: Request) -> worker::Result<Response> {
        let status = |code| Ok(ResponseBuilder::new().with_status(code).empty());
        if !is_websocket(&req) {
            self.refresh(true).await;
            return status(if self.report().await { 204 } else { 503 });
        }
        self.refresh(false).await;
        let credential = req.inner().url().parse().ok().as_ref().and_then(relay_credential);
        let relay = match credential {
            Some(id) => self.agent.lock().await.machine.relay(id).map(|relay| (id, relay)),
            None => None,
        };
        let Some((credential, relay)) = relay else {
            return status(404);
        };
        let pair = WebSocketPair::new()?;
        self.state.wait_until(async move {
            // The errors say what a device sent. Nobody needs to read them.
            let _ = serve(&pair.server, credential, relay).await;
            let _ = pair.server.close(Some(1000), Some(""));
        });
        Response::from_websocket(pair.client)
    }
}

fn seconds() -> u64 {
    (Date::now() / 1000.0) as u64
}

impl RelayObject {
    /// Devices that come at the same time wait for one answer of the panel.
    async fn refresh(&self, now: bool) {
        let mut agent = self.agent.lock().await;
        if !agent.restored {
            // The network has to work while the panel does not.
            agent.restored = true;
            if let Ok(Some(raw)) = self.state.storage().get::<String>(CONFIG).await
                && let Ok(snapshot) = Snapshot::from_panel(raw.as_bytes())
            {
                self.apply(&mut agent, snapshot).await;
            }
        }
        if now || Date::now() >= agent.due {
            let loaded = self.load(&mut agent).await.is_some();
            agent.due = Date::now() + if loaded { FRESH } else { RETRY };
        }
    }

    async fn load(&self, agent: &mut Agent) -> Option<()> {
        let storage = self.state.storage();
        let (raw, snapshot) = match Panel::new(&self.env)?.config().await {
            Ok(raw) => {
                let snapshot = Snapshot::from_panel(&raw).ok()?;
                (Some(String::from_utf8(raw).ok()?), snapshot)
            }
            // The machine was deleted. If a proxy has only said so, the next
            // config brings everything back.
            Err(Some(410)) => (None, Snapshot::default()),
            Err(_) => return None,
        };
        if snapshot != *agent.machine.snapshot() {
            match raw {
                Some(raw) => storage.put(CONFIG, raw).await.ok()?,
                None => _ = storage.delete(CONFIG).await.ok()?,
            }
            self.apply(agent, snapshot).await?;
        }
        Some(())
    }

    async fn apply(&self, agent: &mut Agent, snapshot: Snapshot) -> Option<()> {
        let link = match &snapshot.node {
            Some(node) => self.link_key(&node.id).await?,
            None => Key::default(),
        };
        agent.machine.apply(snapshot, link).ok()
    }

    /// Devices know a relay by this key, so it must outlive the object. One
    /// that cannot be read is an error, never a reason to make another.
    async fn link_key(&self, node: &str) -> Option<Key> {
        let storage = self.state.storage();
        let saved: Option<LinkKey> = storage.get(LINK_KEY).await.ok()?;
        if let Some(saved) = saved.filter(|key| key.node_id == node) {
            return Some(saved.private_key);
        }
        let key = LinkKey {
            node_id: node.into(),
            private_key: rand::random(),
        };
        storage.put(LINK_KEY, &key).await.ok()?;
        Some(key.private_key)
    }

    /// No device waits while a report is on its way.
    async fn report(&self) -> bool {
        let Some(panel) = Panel::new(&self.env) else {
            return false;
        };
        loop {
            let mut agent = self.agent.lock().await;
            let repeated = agent.unsent.is_some();
            let body = match agent.unsent.take() {
                Some(body) => body,
                None => match agent.machine.report(seconds()).encode() {
                    Ok(body) => body,
                    Err(_) => return false,
                },
            };
            agent.unsent = Some(body.clone());
            drop(agent);
            let status = panel.send("report", Some(&body)).await.map(|r| r.status_code());
            // The panel will never take a report that it has refused.
            if matches!(status, Some(204 | 400 | 413 | 422)) {
                self.agent.lock().await.unsent.take_if(|unsent| *unsent == body);
            }
            if status != Some(204) || !repeated {
                return status == Some(204);
            }
        }
    }
}

/// Runs until the device leaves or the relay closes the lane.
async fn serve(socket: &WebSocket, credential: Uuid, relay: Relay) -> io::Result<()> {
    socket.as_ref().set_binary_type(BinaryType::Arraybuffer);
    let events = socket.events().map_err(|_| closed())?;
    socket.accept().map_err(|_| closed())?;
    let reader = StreamReader::new(events.map(|event| match event {
        Ok(WebsocketEvent::Message(message)) => Ok(message.bytes().map_or_else(Bytes::new, Bytes::from)),
        Ok(WebsocketEvent::Close(_)) => Ok(Bytes::new()),
        Err(_) => Err(closed()),
    }));
    let mut stream = tokio::io::join(reader, Writer(socket.clone()));
    tokio::select! {
        accepted = vless::accept(&mut stream, credential.as_bytes()) => accepted?,
        () = Delay::from(REQUEST_TIMEOUT) => return Ok(()),
    }
    relay.serve(stream).await
}

fn closed() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

/// Each write is one message. The platform takes all of it at once, the relay
/// itself limits how much a device may leave unread.
struct Writer(WebSocket);

impl AsyncWrite for Writer {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let sent = self.0.send_with_bytes(bytes);
        Poll::Ready(sent.map(|()| bytes.len()).map_err(|_| closed()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
