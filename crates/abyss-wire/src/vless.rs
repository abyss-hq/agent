//! The request in front of the frames where no Vision and no REALITY add their
//! own. A relay needs its credential alone, the destination is ignored.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VLESS request")
}

/// Read a request for TCP without flow and answer it.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, credential: &[u8; 16]) -> io::Result<()> {
    let mut head = [0; 22];
    io.read_exact(&mut head).await?;
    // Version, credential, no addons, TCP and a port.
    if head[0] != 0 || head[1..17] != *credential || head[17] != 0 || head[18] != 1 {
        return Err(refused());
    }
    let address = match head[21] {
        1 => 4,
        2 => io.read_u8().await?.into(),
        3 => 16,
        _ => return Err(refused()),
    };
    io.read_exact(&mut [0; 255][..address]).await?;
    io.write_all(&[0, 0]).await
}
