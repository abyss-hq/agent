//! What a listener serves besides a Relay. Profiles can share one REALITY
//! port: the first byte tells Vision from HTTP/2, and the path tells the rest.
use crate::{
    Transport,
    http2::{Sessions, below},
};
use http::Method;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

// One token per enabled period. Pausing an exit never touches a Relay stream
// or a neighbor on the same socket, even when the exit resumes before the old
// tasks wake.
#[derive(Clone)]
pub(crate) struct Exit {
    pub transport: Transport,
    pub stop: CancellationToken,
    // Split XHTTP sends the request body and reads its response on separate
    // connections. Uploads queued before a pause cannot join a later download.
    pub sessions: Sessions,
}

/// The transports in force, each of them once.
#[derive(Clone, Default)]
pub(crate) struct Exits(Arc<Mutex<Vec<Exit>>>);

impl Exits {
    pub fn open(&self, transport: Transport) {
        let mut exits = self.0.lock().unwrap();
        if exits.iter().all(|e| e.transport != transport) {
            exits.push(Exit {
                transport,
                stop: CancellationToken::new(),
                sessions: Sessions::default(),
            });
        }
    }

    /// Close the connections of these transports and refuse new ones.
    pub fn close(&self, gone: impl Fn(&Transport) -> bool) {
        for exit in self.0.lock().unwrap().extract_if(.., |e| gone(&e.transport)) {
            exit.stop.cancel();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }

    pub fn has_http(&self) -> bool {
        self.0.lock().unwrap().iter().any(|e| e.transport.is_http())
    }

    pub fn find(&self, transport: &Transport) -> Option<Exit> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.transport == *transport)
            .cloned()
    }

    /// The exit of an HTTP/2 request. A gRPC method is a whole path, and XHTTP
    /// takes everything below its own, which can be the root.
    pub fn route(&self, method: &Method, path: &str) -> Option<Exit> {
        let exits = self.0.lock().unwrap();
        let grpc = exits.iter().find(|e| e.transport.is_method(method, path));
        let xhttp = || {
            exits
                .iter()
                .find(|e| matches!(&e.transport, Transport::Xhttp { path: base, .. } if below(base, path).is_some()))
        };
        grpc.or_else(xhttp).cloned()
    }
}
