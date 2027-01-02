#![cfg(all(any(unix, windows), feature = "server"))]
use abyss_ipc::{
    Client, Error, ExitAction, Status,
    server::{Handler, Server},
};
use serde_json::{Value, json};
#[cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Windows keeps its pipes in a place of their own.
fn socket(temp: &tempfile::TempDir, name: &str) -> PathBuf {
    if cfg!(windows) {
        let dir = temp.path().file_name().unwrap().to_str().unwrap();
        format!(r"\\.\pipe\abyss-test{dir}-{}", name.replace('/', "-")).into()
    } else {
        temp.path().join(name)
    }
}

/// A pipe is free once the tasks of the server before have ended.
async fn again<T>(bind: impl Fn() -> anyhow::Result<T>) -> anyhow::Result<T> {
    for _ in 0..50 {
        if let Ok(server) = bind() {
            return Ok(server);
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    bind()
}

#[derive(Clone, Default)]
struct Agent(Arc<Mutex<Vec<String>>>);

impl Handler for Agent {
    fn probe_map(&self) {
        self.0.lock().unwrap().push("map".into());
    }
    async fn status(&self) -> Value {
        json!({"kind":"device","name":"laptop","extra":"diagnostics"})
    }

    async fn users(&self) -> Option<Value> {
        None
    }

    async fn exit(&self, action: ExitAction) -> anyhow::Result<()> {
        let name = match action {
            ExitAction::Use(name) if name == "missing" => anyhow::bail!("No such exit. See abyssd exit list"),
            ExitAction::Use(name) => name,
            ExitAction::Off => "off".to_owned(),
            ExitAction::Auto => "auto".to_owned(),
            ExitAction::Import(body) => {
                anyhow::ensure!(body == "test import", "Import refused");
                "import".to_owned()
            }
        };
        self.0.lock().unwrap().push(name);
        Ok(())
    }
}

#[tokio::test]
async fn private_socket_serves_all_commands_and_recovers_after_restart() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = socket(&temp, "run/agent.sock");
    let agent = Agent::default();
    let server = Server::bind(&socket, agent.clone())?;
    let client = Client::at(&socket)?;
    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&socket)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(socket.parent().unwrap())?.permissions().mode() & 0o777,
            0o700
        );
    }
    client.health().await?;
    assert_eq!(client.status_document().await?["extra"], "diagnostics");
    assert!(matches!(client.status().await?, Status::Device(_)));
    assert!(agent.0.lock().unwrap().is_empty());
    assert!(matches!(client.map_status().await?, Status::Device(_)));
    assert_eq!(agent.0.lock().unwrap().pop().as_deref(), Some("map"));
    assert_eq!(client.users().await, Err(Error::Unsupported));
    assert_eq!(client.exit_use("missing").await, Err(Error::UnknownExit));
    client.exit_use("Helsinki / №1").await?;
    client.exit_auto().await?;
    client.exit_off().await?;
    client.exit_import("test import".into()).await?;
    assert_eq!(client.exit_import("not valid".into()).await, Err(Error::Refused));
    assert_eq!(*agent.0.lock().unwrap(), ["Helsinki / №1", "auto", "off", "import"]);
    assert!(Server::bind(&socket, agent.clone()).is_err());
    drop(server);
    #[cfg(unix)]
    assert!(!socket.exists());
    assert_eq!(client.health().await, Err(Error::Unavailable));
    let _again = again(|| Server::bind(&socket, agent.clone())).await?;
    client.health().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn drop_does_not_unlink_a_replacement() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = temp.path().join("agent.sock");
    let first = Server::bind(&socket, Agent::default())?;
    fs::rename(&socket, temp.path().join("old"))?;
    let _second = Server::bind(&socket, Agent::default())?;
    drop(first);
    Client::at(&socket)?.health().await?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn desktop_is_closed_by_default_even_to_a_peer_that_can_connect() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = socket(&temp, "desktop.sock");
    let agent = Agent::default();
    let _server = Server::bind_desktop(&socket, agent.clone())?;
    let client = Client::at(socket)?;
    assert_eq!(client.status().await, Err(Error::Denied));
    assert_eq!(client.map_status().await, Err(Error::Denied));
    assert_eq!(client.exit_auto().await, Err(Error::Denied));
    assert!(agent.0.lock().unwrap().is_empty());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test]
async fn desktop_projects_status_checks_the_peer_and_never_exposes_admin_routes() -> anyhow::Result<()> {
    use abyss_ipc::server::Permission;

    #[derive(Clone)]
    struct Device(Agent, bool);
    impl Handler for Device {
        fn probe_map(&self) {
            self.0.probe_map();
        }
        async fn status(&self) -> Value {
            self.0.status().await
        }

        async fn users(&self) -> Option<Value> {
            panic!("admin route reached")
        }

        async fn exit(&self, action: ExitAction) -> anyhow::Result<()> {
            self.0.exit(action).await
        }

        async fn authorize(&self, peer: &abyss_ipc::server::Peer, permission: Permission) -> bool {
            #[cfg(unix)]
            assert_eq!(peer.credentials.pid(), Some(std::process::id() as i32));
            #[cfg(windows)]
            assert!(peer.administrator || !abyss_win::acl::elevated());
            permission == Permission::View || self.1
        }
    }

    let temp = tempfile::tempdir()?;
    let socket = socket(&temp, "desktop.sock");
    let agent = Agent::default();
    let client = Client::at(&socket)?;
    for allow in [false, true] {
        let _server = again(|| Server::bind_desktop(&socket, Device(agent.clone(), allow))).await?;
        let status = client.status_document().await?;
        assert_eq!(status["name"], "laptop");
        assert!(status.get("extra").is_none());
        assert!(agent.0.lock().unwrap().is_empty());
        assert!(matches!(client.map_status().await?, Status::Device(_)));
        assert_eq!(agent.0.lock().unwrap().pop().as_deref(), Some("map"));
        assert_eq!(client.users().await, Err(Error::Denied));
        assert_eq!(client.exit_import("test import".into()).await, Err(Error::Denied));
        if allow {
            assert_eq!(client.exit_use("missing").await, Err(Error::Refused));
            client.exit_use("Berlin").await?;
        } else {
            assert_eq!(client.exit_use("Paris").await, Err(Error::Denied));
        }
    }
    assert_eq!(*agent.0.lock().unwrap(), ["Berlin"]);
    Ok(())
}

#[tokio::test]
async fn commands_check_the_entire_body_before_dispatch() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = socket(&temp, "agent.sock");
    let agent = Agent::default();
    let _server = Server::bind(&socket, agent.clone())?;
    let http = reqwest::Client::builder();
    #[cfg(unix)]
    let http = http.unix_socket(socket).build()?;
    #[cfg(windows)]
    let http = http.windows_named_pipe(socket).build()?;
    for path in ["auto", "off", "use", "import"] {
        let result = http
            .post(format!("http://unix/v1/exit/{path}"))
            .body(vec![0xff])
            .send()
            .await?;
        assert_eq!(result.status(), reqwest::StatusCode::BAD_REQUEST);
    }
    let result = http
        .post("http://unix/v1/exit/off")
        .body(vec![b'a'; abyss_ipc::MAX_REQUEST + 1])
        .send()
        .await?;
    assert_eq!(result.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    assert!(agent.0.lock().unwrap().is_empty());
    Ok(())
}
