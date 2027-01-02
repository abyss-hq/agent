use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::{
    io::IoSlice,
    mem::MaybeUninit,
    os::{fd::BorrowedFd, unix::net::UnixStream},
    path::Path,
};

/// Android's LocalSocket.setFileDescriptorsForSend followed by a byte.
pub fn transfer(dir: &Path, fds: &[BorrowedFd<'_>]) -> anyhow::Result<()> {
    let socket = UnixStream::connect(dir.join("vpn.sock"))?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
    }
    assert_eq!(
        sendmsg(&socket, &[IoSlice::new(&[1])], &mut control, SendFlags::empty())?,
        1
    );
    Ok(())
}
