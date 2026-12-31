//! Shared ownership model for TCP listeners and their sessions. Returning from
//! shutdown means all sessions have dropped their sockets and stopped counting.
use std::{future::Future, io, net::SocketAddr, time::Duration};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::sleep,
};

/// A port of its own, or connections already accepted on a shared one.
pub(crate) enum Source {
    Direct(TcpListener),
    Shared(mpsc::Receiver<TcpStream>),
}

impl Source {
    pub(crate) async fn bind(addr: SocketAddr) -> io::Result<(SocketAddr, Self)> {
        let listener = TcpListener::from_std(abyss_core::listen::tcp(addr)?)?;
        Ok((listener.local_addr()?, Self::Direct(listener)))
    }

    async fn next(&mut self) -> Option<TcpStream> {
        let listener = match self {
            Self::Shared(queue) => return queue.recv().await,
            Self::Direct(listener) => listener,
        };
        let mut pause = Duration::from_millis(10);
        loop {
            if let Ok((socket, _)) = listener.accept().await {
                return Some(socket);
            }
            // A full file descriptor table must not spin the executor.
            sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(1));
        }
    }
}

pub(crate) struct Listener {
    pub(crate) addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Listener {
    pub(crate) fn new<F, Fut>(addr: SocketAddr, run: F) -> Self
    where
        F: FnOnce(oneshot::Receiver<()>) -> Fut,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let (stop, closed) = oneshot::channel();
        Self {
            addr,
            stop,
            task: tokio::spawn(run(closed)),
        }
    }

    pub(crate) fn tcp<F, Fut>(addr: SocketAddr, mut source: Source, limit: usize, accept: F) -> Self
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        Self::new(addr, move |mut stop| async move {
            let mut active = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop => break,
                    Some(_) = active.join_next(), if !active.is_empty() => {},
                    next = source.next() => {
                        let Some(socket) = next else { break };
                        if active.len() < limit {
                            active.spawn(accept(socket));
                        }
                    }
                }
            }
            drop(source);
            active.shutdown().await;
            Ok(())
        })
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub(crate) async fn shutdown(self) -> io::Result<()> {
        let _ = self.stop.send(());
        self.task.await.map_err(io::Error::other)?
    }
}
