//! Shared ownership model for TCP listeners and their sessions. Returning from
//! shutdown means all sessions have dropped their sockets and stopped counting.
use std::{future::Future, io, net::SocketAddr, time::Duration};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::sleep,
};

/// Connections from a shared port that wait for their turn.
const QUEUED: usize = 512;

/// A port of its own, connections already accepted on a shared one, or both.
pub(crate) struct Source {
    listener: Option<TcpListener>,
    queue: Option<mpsc::Receiver<TcpStream>>,
}

impl Source {
    pub(crate) async fn bind(addr: SocketAddr) -> io::Result<(SocketAddr, Self)> {
        let listener = TcpListener::from_std(abyss_core::listen::tcp(addr)?)?;
        let addr = listener.local_addr()?;
        Ok((
            addr,
            Self {
                listener: Some(listener),
                queue: None,
            },
        ))
    }

    pub(crate) fn shared(queue: mpsc::Receiver<TcpStream>) -> Self {
        Self {
            listener: None,
            queue: Some(queue),
        }
    }

    /// Take connections from another port as well.
    pub(crate) fn join(&mut self) -> mpsc::Sender<TcpStream> {
        let (sender, queue) = mpsc::channel(QUEUED);
        self.queue = Some(queue);
        sender
    }

    async fn next(&mut self) -> Option<TcpStream> {
        match (&self.listener, &mut self.queue) {
            (Some(listener), Some(queue)) => tokio::select! {
                socket = accept(listener) => Some(socket),
                Some(socket) = queue.recv() => Some(socket),
            },
            (Some(listener), None) => Some(accept(listener).await),
            (None, Some(queue)) => queue.recv().await,
            (None, None) => None,
        }
    }
}

async fn accept(listener: &TcpListener) -> TcpStream {
    let mut pause = Duration::from_millis(10);
    loop {
        if let Ok((socket, _)) = listener.accept().await {
            return socket;
        }
        // A full file descriptor table must not spin the executor.
        sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(1));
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
