//! The server side of VLESS over WebSocket. A platform or a reverse proxy has
//! already ended TLS, so there is plain HTTP here.
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode, header};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, upgrade::OnUpgrade};
use hyper_util::rt::{TokioIo, TokioTimer};
use meow_transport::Stream;
use std::{convert::Infallible, future::ready, io, sync::Mutex};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Bytes, Message,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

const MAX_MESSAGE: usize = 1 << 20;

/// Answer 404 to everything except of an upgrade at a path that is served.
/// None is a client that has left without one, such as a health check.
pub(crate) async fn accept(socket: TcpStream, serves: impl Fn(&str) -> bool) -> Result<Option<Box<dyn Stream>>> {
    let upgrade = Mutex::new(None);
    let service = service_fn(|mut request| {
        let (response, accepted) = answer(&mut request, &serves);
        *upgrade.lock().unwrap() = accepted;
        ready(Ok::<_, Infallible>(response))
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades()
        .await?;
    let Some(upgrade) = upgrade.into_inner().unwrap() else {
        return Ok(None);
    };
    let parts = upgrade
        .await?
        .downcast::<TokioIo<TcpStream>>()
        .ok()
        .context("unexpected HTTP connection")?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let socket = parts.io.into_inner();
    let ws = WebSocketStream::from_partially_read(socket, parts.read_buf.into(), Role::Server, Some(config)).await;
    let (sink, stream) = ws.split();
    let reader = StreamReader::new(stream.map(|message| match message {
        Ok(Message::Binary(data)) => Ok(data),
        Ok(_) => Ok(Bytes::new()),
        Err(error) => Err(io::Error::other(error)),
    }));
    let sink = sink
        .sink_map_err(io::Error::other)
        .with(|data| ready(Ok::<_, io::Error>(Message::Binary(data))));
    let writer = SinkWriter::new(CopyToBytes::new(sink));
    Ok(Some(Box::new(tokio::io::join(reader, writer))))
}

fn answer(request: &mut Request<Incoming>, serves: impl Fn(&str) -> bool) -> (Response<String>, Option<OnUpgrade>) {
    let mut response = Response::new(String::new());
    let headers = request.headers();
    let upgrade = headers
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let key = headers.get(header::SEC_WEBSOCKET_KEY).filter(|_| upgrade);
    let Some(key) = key.filter(|_| request.method() == http::Method::GET && serves(request.uri().path())) else {
        *response.status_mut() = StatusCode::NOT_FOUND;
        return (response, None);
    };
    let accept = derive_accept_key(key.as_bytes());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());
    headers.insert(header::UPGRADE, "websocket".parse().unwrap());
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept.parse().unwrap());
    (response, Some(hyper::upgrade::on(request)))
}
