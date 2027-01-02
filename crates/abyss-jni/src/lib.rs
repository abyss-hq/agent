//! Android loads this library inside its VPN service. No executable or
//! privileged agent service is installed on the phone.
#![forbid(unsafe_code)]
#![cfg(any(target_os = "android", target_os = "linux"))]

mod enrollment;
#[cfg(target_os = "android")]
mod network;
mod origin;
pub mod service;
pub mod tun;

use jni::{
    EnvUnowned,
    errors::ThrowRuntimeExAndDefault,
    jni_mangle,
    objects::{JObject, JString},
};
use service::{Command, Service};
use std::{path::Path, sync::Mutex};
use tokio::runtime::{Builder, Runtime};

// A single VpnService owns the installation. Android serializes requests on
// a worker thread. A Mutex also makes a late call during shutdown harmless.
// No pointer, reference to an Activity, or thread-local JNIEnv is retained.
struct Host {
    runtime: Runtime,
    service: Service,
}

static HOST: Mutex<Option<Host>> = Mutex::new(None);

fn execute(directory: &str, request: &str) -> Result<String, &'static str> {
    let mut slot = HOST.lock().map_err(|_| "service")?;
    if request == "close" {
        if let Some(host) = slot.take() {
            host.runtime.block_on(host.service.close());
        }
        return Ok("{}".into());
    }
    if request.len() > 2 * abyss_ipc::MAX_REQUEST {
        return Err("too_large");
    }
    let command: Command = serde_json::from_str(request).map_err(|_| "command")?;
    if slot.is_none() {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| "service")?;
        let service = runtime
            .block_on(Service::open(Path::new(directory)))
            .map_err(|_| "storage")?;
        *slot = Some(Host { runtime, service });
    }
    let host = slot.as_mut().ok_or("service")?;
    Ok(host.runtime.block_on(host.service.command(command)).to_string())
}

#[jni_mangle("net.abyss.app.android.agent.NativeAgent")]
pub fn request<'a>(
    mut env: EnvUnowned<'a>,
    _agent: JObject<'a>,
    directory: JString<'a>,
    request: JString<'a>,
) -> JString<'a> {
    env.with_env(|env| {
        #[cfg(target_os = "android")]
        network::install(env, &_agent)?;
        let directory = directory.try_to_string(env)?;
        let request = request.try_to_string(env)?;
        let reply = execute(&directory, &request).unwrap_or_else(|code| serde_json::json!({"fatal":code}).to_string());
        env.new_string(reply)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
