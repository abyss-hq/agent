//! A server that ends TLS in front of a listener, like nginx or a platform.
use anyhow::Result;
use rcgen::Certificate;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer, version::TLS13},
};

pub const NAME: &str = "relay.example.com";

/// Everything stops together with the tasks.
pub async fn front(origin: SocketAddr, tasks: &mut JoinSet<()>) -> Result<(SocketAddr, Certificate)> {
    let own = rcgen::generate_simple_self_signed([NAME.to_owned()])?;
    let key = PrivatePkcs8KeyDer::from(own.signing_key.serialize_der());
    let mut tls = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![own.cert.der().clone()], key.into())?;
    tls.alpn_protocols = vec![b"h2".into(), b"http/1.1".into()];
    let tls = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tasks.spawn(async move {
        let mut clients = JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            clients.spawn(async move {
                let Ok(mut client) = tls.accept(socket).await else {
                    return;
                };
                assert_eq!(client.get_ref().1.server_name(), Some(NAME));
                assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                let mut origin = TcpStream::connect(origin).await.unwrap();
                let _ = copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });
    Ok((addr, own.cert))
}
