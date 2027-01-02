//! HTTP/1 over Unix sockets or named pipes. The desktop and admin routers share only the exit controls and health check.
use crate::{ExitAction, ExposeChange, MAX_REQUEST, Status, routes};
use anyhow::{Result, bail};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode, Uri},
    middleware::{self, Next},
    response::Response,
    routing::{MethodRouter, get, post},
};
use serde_json::Value;
use std::sync::Arc;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::Server;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Server;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
    View,
    Control,
}

/// The kernel supplies the identity. Linux 6.5+ can also pin this particular
/// process through a pidfd, independent of PID reuse.
#[cfg(unix)]
pub struct Peer {
    pub credentials: tokio::net::unix::UCred,
    #[cfg(target_os = "linux")]
    pub pidfd: Option<std::os::fd::OwnedFd>,
}

/// Windows admits only people who are logged in to this computer.
#[cfg(windows)]
pub struct Peer {
    /// Could confirm a request of Windows for administrator rights.
    pub administrator: bool,
}

#[cfg(unix)]
impl Peer {
    fn from_socket(socket: &tokio::net::UnixStream) -> std::io::Result<Self> {
        Ok(Self {
            credentials: socket.peer_cred()?,
            #[cfg(target_os = "linux")]
            pidfd: nix::sys::socket::getsockopt(socket, nix::sys::socket::sockopt::PeerPidfd).ok(),
        })
    }
}

/// The agent owns its runtime and state. IPC only requests snapshots and
/// passes commands to the running agent. Return `None` for unsupported users.
pub trait Handler: Clone + Send + Sync + 'static {
    fn status(&self) -> impl Future<Output = Value> + Send;

    /// A visible map may ask for one rate-limited round of peer checks.
    fn probe_map(&self) {}
    fn users(&self) -> impl Future<Output = Option<Value>> + Send;
    fn exit(&self, action: ExitAction) -> impl Future<Output = Result<()>> + Send;

    /// Only called for the private listener.
    fn expose(&self, _change: ExposeChange) -> impl Future<Output = Result<()>> + Send {
        std::future::ready((|| bail!("This agent cannot expose programs"))())
    }

    /// Only called for the separate desktop listener. The default is closed.
    fn authorize(&self, _peer: &Peer, _permission: Permission) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }
}

fn routes<H: Handler>(handler: H, desktop: bool) -> Router {
    let api = Router::new()
        .route(routes::HEALTH, get(|| async { "ok\n" }))
        .route(routes::USE, command(ExitAction::Use))
        .route(routes::AUTO, command(|_| ExitAction::Auto))
        .route(routes::OFF, command(|_| ExitAction::Off));

    let api = if desktop {
        api.route(routes::STATUS, get(desktop_status::<H>))
            .route_layer(middleware::from_fn_with_state(handler.clone(), authorize::<H>))
            .fallback(|| async { StatusCode::FORBIDDEN })
    } else {
        api.route(routes::STATUS, get(status::<H>))
            .route(routes::USERS, get(users::<H>))
            .route(routes::IMPORT, command(ExitAction::Import))
            .route(routes::EXPOSE, post(expose::<H>))
    };
    api.layer(DefaultBodyLimit::max(MAX_REQUEST)).with_state(handler)
}

async fn authorize<H: Handler>(
    State(handler): State<H>,
    Extension(peer): Extension<Arc<Peer>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let permission = if request.method() == Method::POST {
        Permission::Control
    } else {
        Permission::View
    };
    if !handler.authorize(&peer, permission).await {
        return Err(StatusCode::FORBIDDEN);
    }
    // Only the private CLI receives diagnostic messages from the agent.
    let response = next.run(request).await;
    if !response.status().is_success() {
        return Err(response.status());
    }
    Ok(response)
}

async fn desktop_status<H: Handler>(state: State<H>, method: Method, uri: Uri) -> Result<Json<Status>, StatusCode> {
    match serde_json::from_value(status(state, method, uri).await.0) {
        Ok(status @ Status::Device(_)) => Ok(Json(status.for_desktop())),
        _ => Err(StatusCode::FORBIDDEN),
    }
}

async fn status<H: Handler>(State(handler): State<H>, method: Method, uri: Uri) -> Json<Value> {
    if method == Method::GET && uri.path_and_query().is_some_and(|p| p.as_str() == routes::MAP_STATUS) {
        handler.probe_map();
    }
    Json(handler.status().await)
}

async fn users<H: Handler>(State(handler): State<H>) -> Result<Json<Value>, StatusCode> {
    handler.users().await.map(Json).ok_or(StatusCode::NOT_FOUND)
}

async fn expose<H: Handler>(State(handler): State<H>, body: String) -> Result<(), (StatusCode, String)> {
    let change = serde_json::from_str(&body).map_err(|_| (StatusCode::BAD_REQUEST, "Unknown change".into()))?;
    handler
        .expose(change)
        .await
        .map_err(|err| (StatusCode::CONFLICT, err.to_string()))
}

// Extract a bounded UTF-8 body even for commands without arguments.
fn command<H: Handler>(parse: fn(String) -> ExitAction) -> MethodRouter<H> {
    post(move |State(handler): State<H>, body: String| async move {
        handler
            .exit(parse(body))
            .await
            .map_err(|err| (StatusCode::CONFLICT, err.to_string()))
    })
}
