use std::cell::Cell;

use abyss_protocol::Snapshot;
use futures_util::StreamExt;
use http::{HeaderMap, StatusCode};
use worker::{
    AbortSignal, CacheMode, Context, Env, Fetch, Method, Request, RequestInit, RequestRedirect, Response,
    ResponseBuilder, ScheduleContext, ScheduledEvent, event, js_sys, web_sys,
};

use crate::{MAX_DOCUMENT, active_hosts, answer, heartbeat, panel_base, subscription};

// Requests in the same isolate share the panel's rate limit. Keep only a
// deadline, never credentials, host assignments or subscription data.
thread_local! {
    static RETRY_AT: Cell<f64> = const { Cell::new(0.0) };
}

fn retry_after() -> u32 {
    ((RETRY_AT.get() - js_sys::Date::now()) / 1000.0).ceil() as u32
}

struct Panel {
    base: String,
    bearer: String,
}

impl Panel {
    fn new(env: &Env) -> Option<Self> {
        let base = panel_base(&env.var("ABYSS_PANEL").ok()?.to_string())?;
        let bearer = env.secret("ABYSS_BEARER").ok()?.to_string();
        if bearer.is_empty() || !bearer.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        Some(Self { base, bearer })
    }

    async fn send(&self, path: &str, body: Option<&[u8]>) -> Option<Response> {
        if retry_after() > 0 {
            return None;
        }
        let mut init = RequestInit::new();
        init.with_redirect(RequestRedirect::Manual)
            .with_cache(CacheMode::NoStore);
        init.headers
            .set("authorization", &format!("Bearer {}", self.bearer))
            .ok()?;
        if let Some(bytes) = body {
            init.headers.set("content-type", "application/json").ok()?;
            init.with_method(Method::Post)
                .with_body(Some(js_sys::Uint8Array::from(bytes).into()));
        }
        let req = Request::new_with_init(&format!("{}/{path}", self.base), &init).ok()?;
        let signal = AbortSignal::from(web_sys::AbortSignal::timeout_with_u32(10_000));
        let response = Fetch::Request(req).send_with_signal(&signal).await.ok()?;
        if response.status_code() == 429 {
            let value = response.headers().get("retry-after").ok()??;
            let now = js_sys::Date::now();
            let deadline = match value.parse::<u32>() {
                Ok(seconds) => now + f64::from(seconds) * 1000.0,
                Err(_) => js_sys::Date::parse(&value),
            };
            if deadline > now {
                RETRY_AT.set(RETRY_AT.get().max(deadline.min(now + 300_000.0)));
            }
            return None;
        }
        Some(response)
    }

    async fn snapshot(&self) -> Option<Snapshot> {
        // With no 'after' the panel returns the current assignment immediately.
        let response = self.send("config", None).await?;
        let bytes = document(response, 1 << 20).await?;
        Snapshot::from_panel(&bytes).ok()
    }
}

// Bound the decoded stream even if the server omits Content-Length or compresses it.
async fn document(mut response: Response, limit: usize) -> Option<Vec<u8>> {
    if response.status_code() != 200 {
        return None;
    }
    let mut stream = response.stream().ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if chunk.len() > limit - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

async fn serve(req: Request, env: &Env) -> Result<Response, StatusCode> {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let uri = req.inner().url().parse().map_err(|_| StatusCode::NOT_FOUND)?;
    let link = subscription(&req.inner().method(), &uri, &HeaderMap::from(req.headers()))?;
    let panel = Panel::new(env).ok_or(unavailable)?;
    let config = panel.snapshot().await.ok_or(unavailable)?;
    if !active_hosts(&config).contains(&link.host) {
        return Err(StatusCode::NOT_FOUND);
    }

    let response = panel.send("links", Some(&link.body)).await.ok_or(unavailable)?;
    let bytes = document(response, MAX_DOCUMENT).await.ok_or(unavailable)?;
    let (parts, body) = answer(&bytes, link.head).ok_or(unavailable)?.into_parts();
    let builder = ResponseBuilder::new()
        .with_status(parts.status.as_u16())
        .with_headers(parts.headers.into());
    Ok(if body.is_empty() {
        builder.empty()
    } else {
        builder.fixed(body)
    })
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> worker::Result<Response> {
    // The event macro logs returned errors. Never propagate a runtime error
    // containing a request URL, panel response or credential.
    let status = match serve(req, &env).await {
        Ok(response) => return Ok(response),
        Err(status) => status,
    };
    let mut builder = ResponseBuilder::new()
        .with_status(status.as_u16())
        .with_header("cache-control", "private, no-store")?;
    if status == StatusCode::METHOD_NOT_ALLOWED {
        builder = builder.with_header("allow", "GET, HEAD")?;
    } else if status == StatusCode::SERVICE_UNAVAILABLE {
        let seconds = match retry_after() {
            0 => 30,
            delay => delay,
        };
        builder = builder.with_header("retry-after", &seconds.to_string())?;
    }
    Ok(builder.empty())
}

async fn report(env: &Env) -> Option<()> {
    let panel = Panel::new(env)?;
    let snapshot = panel.snapshot().await?;
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let body = heartbeat(&snapshot, now).encode().ok()?;
    let response = panel.send("report", Some(&body)).await?;
    (response.status_code() == 204).then_some(())
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    if report(&env).await.is_none() {
        worker::console_error!("Edge heartbeat failed");
    }
}
