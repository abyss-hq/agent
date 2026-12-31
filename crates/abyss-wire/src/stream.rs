//! Framed relay streams.
use crate::{Frame, MAX_FRAME_LEN};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maintains partial input across cancelled reads (e.g. in tokio::select!).
pub struct FrameReader<R> {
    inner: R,
    frame: [u8; MAX_FRAME_LEN + 2],
    filled: usize,
}
impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            frame: [0; MAX_FRAME_LEN + 2],
            filled: 0,
        }
    }
    async fn take(&mut self, n: usize) -> io::Result<()> {
        while self.filled < n {
            let m = self.inner.read(&mut self.frame[self.filled..n]).await?;
            if m == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.filled += m;
        }
        Ok(())
    }
    pub async fn read(&mut self) -> io::Result<Frame> {
        self.take(2).await?;
        let len = usize::from(u16::from_be_bytes([self.frame[0], self.frame[1]]));
        if !(1..=MAX_FRAME_LEN).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.take(len + 2).await?;
        self.filled = 0;
        Frame::decode(&self.frame[..len + 2])
    }
}

/// Only use when cancelling will also discard the stream, e.g. during HELLO.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    FrameReader::new(r).read().await
}
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> io::Result<()> {
    w.write_all(&frame.encode()?).await?;
    w.flush().await
}
