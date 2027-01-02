//! Reqwest cannot bind a socket through Android before connect. Give it
//! a Unix stream carrying exactly one origin's TCP connection instead.
//! Reqwest retains the original URL, TLS, timeouts and redirect policy.
use reqwest::Url;
use rustix::{
    net::sockopt::socket_peercred,
    process::{geteuid, getpid},
};
use std::{io, path::PathBuf, time::Duration};
use tokio::{io::copy_bidirectional, net::UnixListener, task::JoinSet, time::timeout};
use tokio_util::task::AbortOnDropHandle;

pub struct Origin {
    pub socket: PathBuf,
    _worker: AbortOnDropHandle<()>,
}

impl Origin {
    pub fn new(url: &Url) -> io::Result<Self> {
        let host = url.host_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
        let port = url.port_or_known_default().ok_or(io::ErrorKind::InvalidInput)?;
        // Abstract sockets disappear with the listener, even after a crash.
        // Only this process can ask for a connection. Neither a hostname
        // nor an address is ever accepted from the stream.
        let socket = PathBuf::from(format!("\0abyss-{}", uuid::Uuid::new_v4()));
        let listener = UnixListener::bind(&socket)?;
        let worker = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        let Ok((mut local, _)) = accepted else { return };
                        if connections.len() >= 16 || !socket_peercred(&local)
                            .is_ok_and(|peer| peer.pid == getpid() && peer.uid == geteuid())
                        {
                            continue;
                        }
                        let host = host.clone();
                        connections.spawn(async move {
                            let dial = meow_common::connect_tcp_host(&host, port);
                            if let Ok(Ok(mut remote)) = timeout(Duration::from_secs(10), dial).await {
                                let _ = copy_bidirectional(&mut local, &mut remote).await;
                            }
                        });
                    }
                }
            }
        });
        Ok(Self {
            socket,
            _worker: AbortOnDropHandle::new(worker),
        })
    }
}
