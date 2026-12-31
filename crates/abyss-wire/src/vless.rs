//! The request of VLESS where the transport around it needs no flow: in a
//! WebSocket, over gRPC and over XHTTP.
use std::{io, net::IpAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The answer to a request, before the first byte of the payload.
pub const ACCEPTED: [u8; 2] = [0, 0];

/// What a client asks for, a host with a port or packets that each have one.
pub enum Request {
    Tcp(String, u16),
    Udp(String, u16),
    Xudp,
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VLESS request")
}

/// The version and the credential come first, so that an unknown one is
/// refused before anything else is read.
pub async fn credential<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<[u8; 16]> {
    if io.read_u8().await? != 0 {
        return Err(refused());
    }
    let mut id = [0; 16];
    io.read_exact(&mut id).await?;
    Ok(id)
}

pub async fn request<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<Request> {
    // A flow would be named in the addons.
    if io.read_u8().await? != 0 {
        return Err(refused());
    }
    let target = match io.read_u8().await? {
        1 => Request::Tcp,
        2 => Request::Udp,
        3 => return Ok(Request::Xudp),
        _ => return Err(refused()),
    };
    let port = io.read_u16().await?;
    let host = match io.read_u8().await? {
        1 => IpAddr::from(io.read_u32().await?.to_be_bytes()).to_string(),
        2 => {
            let mut name = vec![0; io.read_u8().await?.into()];
            io.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| refused())?
        }
        3 => IpAddr::from(io.read_u128().await?.to_be_bytes()).to_string(),
        _ => return Err(refused()),
    };
    Ok(target(host, port))
}

/// Answer the one credential of a relay. The destination is ignored.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, expected: &[u8; 16]) -> io::Result<()> {
    if credential(io).await? != *expected || !matches!(request(io).await?, Request::Tcp(..)) {
        return Err(refused());
    }
    io.write_all(&ACCEPTED).await
}
