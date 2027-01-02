//! Read the ClientHello of a connection and leave every byte of it in the
//! socket, for whoever serves the connection on a shared port.
use std::time::Duration;

use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::rustls::server::{Acceptor, ClientHello};

const TIMEOUT: Duration = Duration::from_secs(4);
const MAX_BYTES: usize = 16 << 10;

/// None for anything else than TLS, and for a client that does not send a
/// whole ClientHello in time.
pub async fn peek<T>(socket: &TcpStream, read: impl FnOnce(&ClientHello<'_>) -> T) -> Option<T> {
    timeout(TIMEOUT, wait(socket, read)).await.ok().flatten()
}

async fn wait<T>(socket: &TcpStream, read: impl FnOnce(&ClientHello<'_>) -> T) -> Option<T> {
    let mut bytes = vec![0_u8; MAX_BYTES];
    let mut acceptor = Acceptor::default();
    let mut consumed = 0;
    while consumed < bytes.len() {
        let Ok(size) = socket.peek(&mut bytes).await else {
            return None;
        };
        if size == 0 || bytes[0] != 22 {
            return None;
        }
        if size <= consumed {
            // peek stays readable while an incomplete record is buffered.
            sleep(Duration::from_millis(5)).await;
            continue;
        }
        let mut input = &bytes[consumed..size];
        while !input.is_empty() {
            match acceptor.read_tls(&mut input) {
                Ok(0) | Err(_) => return None,
                Ok(n) => consumed += n,
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => return Some(read(&accepted.client_hello())),
                Ok(None) => {}
                Err(_) => return None,
            }
        }
    }
    None
}
