//! A process default alone need not reach sockets created by a translated
//! native library. Ask the VPN service about each new socket, before connect.
//! The global reference is to the NativeAgent singleton, never an Activity.
use jni::{
    Env, JValue, JavaVM, jni_sig, jni_str,
    objects::{JObject, JString},
    refs::Global,
};
use meow_common::{HostResolver, SocketProtector};
use std::{
    io,
    net::IpAddr,
    os::fd::RawFd,
    sync::{Arc, OnceLock},
};

struct Android {
    vm: JavaVM,
    agent: Arc<Global<JObject<'static>>>,
}

pub fn install(env: &Env<'_>, agent: &JObject<'_>) -> jni::errors::Result<()> {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    if INSTALLED.get().is_none() {
        let android = Arc::new(Android {
            vm: env.get_java_vm()?,
            agent: Arc::new(env.new_global_ref(agent)?),
        });
        INSTALLED.get_or_init(|| {
            meow_common::set_socket_protector(android.clone());
            meow_common::set_host_resolver(android);
        });
    }
    Ok(())
}

impl SocketProtector for Android {
    fn protect(&self, fd: RawFd) -> io::Result<()> {
        let bound = self.vm.attach_current_thread(|env| {
            env.call_method(
                self.agent.as_ref(),
                jni_str!("bindSocket"),
                jni_sig!("(I)Z"),
                &[JValue::Int(fd)],
            )?
            .z()
        });
        if matches!(bound, Ok(true)) {
            Ok(())
        } else {
            // Never fall back to a default route that could be our own VPN.
            Err(io::ErrorKind::NotConnected.into())
        }
    }
}

#[async_trait::async_trait]
impl HostResolver for Android {
    async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
        self.resolve_all(host)
            .await?
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::NotFound.into())
    }

    async fn resolve_all(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let host = host.to_owned();
        let agent = self.agent.clone();
        let vm = self.vm.clone();
        let answer = tokio::task::spawn_blocking(move || {
            vm.attach_current_thread(|env| {
                let name = env.new_string(host)?;
                let result = env
                    .call_method(
                        agent.as_ref(),
                        jni_str!("resolve"),
                        jni_sig!("(Ljava/lang/String;)Ljava/lang/String;"),
                        &[JValue::Object(&name)],
                    )?
                    .l()?;
                env.cast_local::<JString>(result)?.try_to_string(env)
            })
        })
        .await
        .map_err(|_| io::ErrorKind::Interrupted)?
        .map_err(|_| io::ErrorKind::NotConnected)?;
        let ips: Vec<IpAddr> = answer.lines().filter_map(|s| s.parse().ok()).collect();
        if ips.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(ips)
    }
}
