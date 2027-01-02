//! A reverse proxy for one program on this computer. It tells the program
//! which device asks, and lets no device claim to be another one.
use super::{Visit, dial};
use http_body_util::{Either, Full};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri, Version,
    body::{Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, net::Ipv4Addr, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};

const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// The name of the device behind a request. Absent for this computer itself.
const DEVICE: HeaderName = HeaderName::from_static("abyss-device");
const FORWARDED: [(&str, HeaderName); 3] = [
    ("for", HeaderName::from_static("x-forwarded-for")),
    ("host", HeaderName::from_static("x-forwarded-host")),
    ("proto", HeaderName::from_static("x-forwarded-proto")),
];
/// They concern one connection, not the request.
const HOP: [HeaderName; 7] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::UPGRADE,
];

type Body = Either<Incoming, Full<Bytes>>;

pub(super) async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    target: u16,
    visit: Visit,
    scheme: &'static str,
) {
    let service = service_fn(|request| {
        let visit = visit.clone();
        async move { Ok::<_, Infallible>(forward(request, target, &visit, scheme).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

fn refuse(status: StatusCode, text: String) -> Response<Body> {
    let mut response = Response::new(Either::Right(Full::from(text + "\n")));
    *response.status_mut() = status;
    let plain = HeaderValue::from_static("text/plain; charset=utf-8");
    response.headers_mut().insert(header::CONTENT_TYPE, plain);
    response
}

/// A website that gives its own name the address of this computer must not
/// reach the program through the browser of a device.
fn addressed(host: &str, visit: &Visit) -> bool {
    let host = host.rsplit_once(':').map_or(host, |(name, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            name
        } else {
            host
        }
    });
    let host = host.strip_suffix('.').unwrap_or(host);
    host.parse::<Ipv4Addr>().is_ok_and(|ip| ip == visit.own) || visit.names.is(host, visit.own)
}

/// Programs that turn headers into variables, as PHP does, take `_` for `-`.
fn is_claim(name: &HeaderName) -> bool {
    let name = name.as_str().replace('_', "-");
    name == "forwarded" || name.starts_with("x-forwarded-") || name == "x-real-ip" || name.starts_with("abyss-")
}

/// The protocol that the client wants to change to.
fn wanted_upgrade(headers: &HeaderMap) -> Option<HeaderValue> {
    let connection = headers.get_all(header::CONNECTION).iter();
    let asked = connection
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    headers.get(header::UPGRADE).filter(|_| asked).cloned()
}

fn drop_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| token.trim().parse().ok())
        .collect();
    for name in HOP.iter().chain(&named) {
        headers.remove(name);
    }
}

fn keep_upgrade(headers: &mut HeaderMap, protocol: HeaderValue) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, protocol);
}

async fn forward(mut request: Request<Incoming>, target: u16, visit: &Visit, scheme: &'static str) -> Response<Body> {
    let host = request.headers().get(header::HOST).cloned();
    let Some(host) = host.filter(|host| host.to_str().is_ok_and(|host| addressed(host, visit))) else {
        return refuse(
            StatusCode::MISDIRECTED_REQUEST,
            "This is not a name of this device in the Mesh".into(),
        );
    };
    // A proxy request names a server, and CONNECT has no path at all.
    let Some(path) = request
        .uri()
        .path_and_query()
        .cloned()
        .filter(|_| request.uri().scheme().is_none())
    else {
        return refuse(StatusCode::BAD_REQUEST, "This is not a proxy".into());
    };
    let upgrade = wanted_upgrade(request.headers());
    let client: Option<OnUpgrade> = upgrade.is_some().then(|| hyper::upgrade::on(&mut request));
    let (mut head, body) = request.into_parts();
    drop_hop_headers(&mut head.headers);
    let claims: Vec<_> = head.headers.keys().filter(|name| is_claim(name)).cloned().collect();
    for name in claims {
        head.headers.remove(name);
    }
    if let Some(protocol) = upgrade {
        keep_upgrade(&mut head.headers, protocol);
    }
    for (what, name) in FORWARDED {
        let value = match what {
            "for" => HeaderValue::from_str(&visit.peer.to_string()).ok(),
            "host" => Some(host.clone()),
            _ => Some(HeaderValue::from_static(scheme)),
        };
        if let Some(value) = value {
            head.headers.insert(name, value);
        }
    }
    let device = visit.names.name_of(visit.peer).filter(|_| visit.peer != visit.own);
    if let Some(device) = device.and_then(|name| HeaderValue::from_str(name).ok()) {
        head.headers.insert(DEVICE, device);
    }
    head.uri = Uri::from(path);
    head.version = Version::HTTP_11;

    let Ok(stream) = dial(target).await else {
        return refuse(
            StatusCode::BAD_GATEWAY,
            format!("No program listens on port {target} of this device"),
        );
    };
    let _ = stream.set_nodelay(true);
    let failed = || refuse(StatusCode::BAD_GATEWAY, "The program did not answer".into());
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await else {
        return failed();
    };
    // It ends with the body of the answer, or with the upgraded connection.
    tokio::spawn(connection.with_upgrades());
    let Ok(mut response) = sender.send_request(Request::from_parts(head, body)).await else {
        return failed();
    };
    let switched = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    let protocol = response.headers().get(header::UPGRADE).cloned();
    drop_hop_headers(response.headers_mut());
    if switched {
        let (Some(client), Some(protocol)) = (client, protocol) else {
            return failed();
        };
        keep_upgrade(response.headers_mut(), protocol);
        let program = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            if let (Ok(client), Ok(program)) = tokio::join!(client, program) {
                let _ = copy_bidirectional(&mut TokioIo::new(client), &mut TokioIo::new(program)).await;
            }
        });
        return response.map(|_| Either::Right(Full::default()));
    }
    response.map(Either::Left)
}
