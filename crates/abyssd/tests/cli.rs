//! Exercise the command surface as a user would, with no privileges or panel.
use abyss_core::StateDir;
use abyssd::cli::{Options, RuntimeStatus, Server};
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use serde_json::{Value, json};
use std::{path::Path, process::Command};

fn cli(state: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_abyssd"));
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("--state-dir")
        .arg(state);
    cmd
}

#[test]
fn snapshot_checks_have_no_registration_side_effects() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = tmp.path().join("no state yet");
    let check = cli(&state)
        .args(["check", "../../protocol/v1/testdata/config.profiles.json"])
        .output()?;
    assert!(check.status.success());
    assert!(String::from_utf8(check.stdout)?.contains("Valid Node API"));
    assert!(!state.exists());
    let status = cli(&state).args(["status", "--json"]).output()?;
    assert!(status.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout)?,
        json!({"kind":"unregistered","runtime":null})
    );
    Ok(())
}

#[test]
fn rejected_values_are_never_echoed() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let state = tmp.path().join("state");
    for args in [
        &["enroll", "example-sensitive-value"][..],
        &["run", "--lab-private"],
        &["run", "--edge-port", "0"],
        &["run", "--edge-port", "example-sensitive-value"],
        &["run", "--listen", "example-sensitive-value"],
    ] {
        let result = cli(&state).args(args).output()?;
        assert_eq!(result.status.code(), Some(2));
        for channel in [result.stdout, result.stderr] {
            assert!(!String::from_utf8(channel)?.contains("example-sensitive-value"));
        }
    }
    assert!(!state.exists());
    Ok(())
}

#[test]
fn help_examples_and_completion_shells_are_valid() -> Result<()> {
    Options::command().debug_assert();
    let help = Command::new(env!("CARGO_BIN_EXE_abyssd")).arg("--help").output()?;
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout)?;
    let mut count = 0;
    for example in help.lines().map(str::trim).filter(|s| s.starts_with("abyssd ")) {
        Options::try_parse_from(shlex::split(example).context("unbalanced quotes")?)?;
        count += 1;
    }
    assert!(count >= 5);
    for shell in ["bash", "zsh", "powershell", "fish", "elvish"] {
        let out = Command::new(env!("CARGO_BIN_EXE_abyssd"))
            .args(["completions", shell])
            .output()?;
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout)?.contains("abyssd"));
    }
    Ok(())
}

#[test]
fn piped_output_is_plain_and_the_shell_comes_from_the_environment() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let run = |shell: &str, args: &[&str]| {
        cli(tmp.path())
            .env_remove("CLICOLOR_FORCE")
            .env("SHELL", shell)
            .args(args)
            .output()
    };
    let check = run("", &["check", "../../protocol/v1/testdata/config.idle.json"])?;
    assert_eq!(
        check.stdout,
        "● Valid Node API v1 snapshot\n  Devices      0\n".as_bytes()
    );
    let failed = run("", &["check", "missing.json"])?;
    assert_eq!(failed.stderr, b"Error  Cannot read the snapshot\n");
    for (path, shell) in [("/bin/zsh", "zsh"), ("/usr/bin/pwsh", "powershell")] {
        let expected = run("", &["completions", shell])?;
        assert!(expected.status.success());
        assert_eq!(run(path, &["completions"])?.stdout, expected.stdout);
    }
    let unknown = run("/opt/other", &["completions"])?;
    assert_eq!(
        unknown.stderr,
        b"Error  Choose a shell with abyssd completions --help\n"
    );
    Ok(())
}

#[test]
fn colors_follow_the_environment_and_never_reach_a_program() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let run = |env: &[(&str, &str)], args: &[&str]| -> Result<String> {
        let mut cmd = cli(&tmp.path().join("state"));
        cmd.env_remove("NO_COLOR").envs(env.iter().copied()).args(args);
        Ok(String::from_utf8(cmd.output()?.stdout)?)
    };
    let forced = [("CLICOLOR_FORCE", "1")];
    assert!(run(&forced, &["status"])?.contains("\u{1b}["));
    assert!(run(&forced, &["--help"])?.contains("\u{1b}["));
    for args in [
        &["status", "--json"][..],
        &["unit", "--device"],
        &["unit", "--guard"],
        &["completions", "bash"],
    ] {
        assert!(!run(&forced, args)?.contains('\u{1b}'), "{args:?}");
    }
    assert!(!run(&[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "0")], &["status"])?.contains('\u{1b}'));
    Ok(())
}

/// Names and errors come from other people. Only the page moves the cursor.
#[tokio::test]
async fn a_page_names_the_trouble_without_its_control_characters() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let state = StateDir::open(&path)?;
    let status = RuntimeStatus::default();
    let _server = Server::start(&state, &path, status.clone())?;
    status.set_info(json!({
        "machine_id":"m-1", "node_id":"n-1", "generation":7, "status":"active", "listening":false,
        "listen":"0.0.0.0:443", "start_error":"port\u{1b}[2J is\u{202e} taken", "users":2, "online":1,
        "connections":1, "up":2048, "down":0, "last_config_error":"",
        "roles":[{"role":"exit_node"},{"role":"relay"},{"role":"forwarder"}],
    }));
    let text = read_status(&path, false).await?;
    for line in [
        "◆ Exit node  ·  Relay",
        "  Inbound      not listening on 0.0.0.0:443",
        "             ◆ start error: port[2J is taken",
        "  Users        2, 1 online, 1 connection",
        "  Traffic      ↑ 2.0 KiB  ↓ 0 B",
        "  Config       last ok never, generation 7",
        "  Machine      m-1",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    assert_eq!(text.matches("Relay").count(), 1);
    assert!(text.contains("Mesh") && text.contains("Traffic forwarding"));
    assert!(!text.contains("last error"));
    Ok(())
}

/// A server is in its network from the approval on. What it may lack is a
/// function.
#[tokio::test]
async fn a_server_without_a_function_does_not_wait_for_a_network() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let state = StateDir::open(&path)?;
    let status = RuntimeStatus::default();
    let _server = Server::start(&state, &path, status.clone())?;
    status.set_info(json!({"machine_id":"m-1", "idle":true, "generation":0}));
    let text = read_status(&path, false).await?;
    let mut lines = text.lines();
    assert!(
        lines.next().is_some_and(|l| l.ends_with(" Joined, no functions yet")),
        "{text}"
    );
    assert_eq!(lines.next(), Some("  An admin switches them on in the panel."));
    assert!(!text.contains("network"), "{text}");
    Ok(())
}

/// On a terminal the command asks for what it does not know and waits in
/// sight. The same words stand in a pipe, see the tests of the panel.
#[cfg(target_os = "linux")]
#[test]
fn joining_on_a_terminal_asks_for_the_panel_and_shows_the_code() -> Result<()> {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::{
        fs::File,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let mut code: Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/device-join-code.laptop.json"
    ))?;
    code["interval"] = json!(1);
    let joined = include_str!("../../../protocol/v1/testdata/device-enrolled.laptop.json");
    let panel = std::thread::spawn(move || -> Result<()> {
        for (status, body) in [
            (200, code.to_string()),
            (400, json!({"error":"authorization_pending"}).to_string()),
            (200, joined.to_owned()),
        ] {
            let mut conn = BufReader::new(listener.accept()?.0);
            let mut length = 0;
            loop {
                let mut line = String::new();
                conn.read_line(&mut line)?;
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    length = n.trim().parse()?;
                }
                if line == "\r\n" {
                    break;
                }
            }
            conn.read_exact(&mut vec![0; length])?;
            write!(
                conn.get_mut(),
                "HTTP/1.1 {status} Answer\r\nConnection: close\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
        }
        Ok(())
    });

    let main = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    grantpt(&main)?;
    unlockpt(&main)?;
    let name = ptsname(&main, Vec::new())?;
    let terminal = File::options().read(true).write(true).open(name.to_str()?)?;
    let tmp = tempfile::tempdir()?;
    let mut child = cli(&tmp.path().join("state"))
        .env("TERM", "xterm")
        .args(["join", "--device"])
        .stdin(terminal.try_clone()?)
        .stdout(terminal.try_clone()?)
        .stderr(terminal)
        .spawn()?;
    let mut main = File::from(main);
    let mut keys = main.try_clone()?;
    let (send, receive) = std::sync::mpsc::channel();
    // The terminal reports an error once the command has closed it.
    std::thread::spawn(move || {
        let mut part = [0; 4096];
        while let Ok(n @ 1..) = main.read(&mut part) {
            let _ = send.send(part[..n].to_vec());
        }
    });
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut asked = false;
    while let Ok(part) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        seen.extend(part);
        if !asked && String::from_utf8_lossy(&seen).contains("The address of your panel") {
            asked = true;
            keys.write_all(format!("{url}\r").as_bytes())?;
        }
    }
    let seen = String::from_utf8_lossy(&seen).into_owned();
    if child.try_wait()?.is_none() && Instant::now() >= deadline {
        child.kill()?;
    }
    assert!(child.wait()?.success(), "{seen}");
    for text in [
        "WDJB-MJHT",
        "Waiting for you",
        "Approved",
        "laptop is in the network home: 100.71.18.40",
    ] {
        assert!(seen.contains(text), "{text} is missing in {seen}");
    }
    panel.join().unwrap()
}

async fn read_status(path: &Path, json: bool) -> Result<String> {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_abyssd"));
    cmd.arg("--state-dir").arg(path).arg("status");
    if json {
        cmd.arg("--json");
    }
    let out = tokio::time::timeout(std::time::Duration::from_secs(5), cmd.kill_on_drop(true).output()).await??;
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert!(!out.stdout.contains(&0x1b));
    Ok(String::from_utf8(out.stdout)?)
}

fn join_computer(state: &StateDir) -> Result<()> {
    let enrollment: Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/device-enrolled.laptop.json"
    ))?;
    let credentials = json!({
        "url":"https://panel.example","signer":enrollment["signer"],
        "device_id":enrollment["device_id"],"network_id":enrollment["network"]["id"],
        "bearer":enrollment["access_token"],"token_sha256":"a".repeat(64)
    });
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    Ok(())
}

#[tokio::test]
async fn a_computer_is_a_device_whether_or_not_the_daemon_runs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let state = StateDir::open(&path)?;
    join_computer(&state)?;
    let kind = async || {
        Ok::<_, anyhow::Error>(serde_json::from_str::<Value>(&read_status(&path, true).await?)?["kind"].clone())
    };
    let server = Server::start(&state, &path, RuntimeStatus::default())?;
    assert_eq!(kind().await?, "device");
    drop(server);
    assert_eq!(kind().await?, "device");
    assert!(read_status(&path, false).await?.contains("Computer    "));
    Ok(())
}

/// The default ACME directory of an installed config is not a request for ACME.
#[tokio::test]
async fn a_config_file_runs_a_local_snapshot() -> Result<()> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let temp = tempfile::tempdir()?;
    let config = temp.path().join("config.toml");
    let run = |extra: &str| -> Result<tokio::process::Command> {
        let state = temp.path().join("state");
        std::fs::write(&config, format!("state_dir = {state:?}\n{extra}"))?;
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_abyssd"));
        cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
            .arg("-c")
            .arg(&config)
            .args(["run", "--snapshot", "../../protocol/v1/testdata/config.idle.json"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        Ok(cmd)
    };
    let limit = std::time::Duration::from_secs(5);
    let mut child = run("")?.spawn()?;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = tokio::time::timeout(limit, lines.next_line()).await??;
    assert_eq!(first.as_deref(), Some("● Local snapshot active"));
    child.kill().await?;
    let refused = run("acme_directory = 'https://ca.example.org/directory'")?.output();
    let refused = tokio::time::timeout(limit, refused).await??;
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8(refused.stderr)?.contains("ACME requires an enrolled machine"));
    Ok(())
}

#[tokio::test]
async fn endpoint_is_live_private_and_secret_free() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let state = StateDir::open(&path)?;
    let initial = read_status(&path, true).await?;
    assert_eq!(
        serde_json::from_str::<Value>(&initial)?,
        json!({"kind":"unregistered","runtime":null})
    );
    let id = uuid::Uuid::new_v4().to_string();
    let credentials = json!({
        "url": "https://panel.example.org/private",
        "machine_id": id,
        "bearer": format!("abyss-mk1-{id}-{}", "x".repeat(43)),
        "token_sha256": "0".repeat(64),
    });
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    let status = RuntimeStatus::default();
    let server = Server::start(&state, &path, status.clone())?;
    let waiting = read_status(&path, true).await?;
    assert_eq!(serde_json::from_str::<Value>(&waiting)?["runtime"]["state"], "waiting");
    assert!(Server::start(&state, &path, status.clone()).is_err());
    status.set_node(vec!["exit_node".into(), "relay".into(), "forwarder".into()], 3);
    let text = read_status(&path, false).await?;
    let value = serde_json::from_str::<Value>(&read_status(&path, true).await?)?;
    assert_eq!(value["runtime"]["online"], 3);
    assert_eq!(value["machine_id"], id);
    assert!(text.contains("Exit node") && text.matches("Relay").count() == 1);
    for secret in ["private", "bearer", "token_sha256", "xxxxxx"] {
        assert!(!value.to_string().contains(secret));
        assert!(!text.contains(secret));
    }
    drop(server);
    assert!(!path.join("status.sock").exists());
    Ok(())
}

#[tokio::test]
async fn local_snapshot_cli_sees_traffic_before_the_next_maintenance_tick() -> Result<()> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{Duration, sleep, timeout},
    };
    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    let snapshot = temp.path().join("snapshot.json");
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let address = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let mut config: Value =
        serde_json::from_slice(include_bytes!("../../../protocol/v1/testdata/config.forwarder.json"))?;
    config["node"]["forward"]["port"] = json!(address.port());
    config["node"]["forward"]["upstream"] = json!({"address":"127.0.0.1","port":target.local_addr()?.port()});
    std::fs::write(&snapshot, serde_json::to_vec(&config)?)?;
    let mut daemon = tokio::process::Command::from(cli(&state))
        .args(["run", "--lab-private", "--snapshot"])
        .arg(&snapshot)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    timeout(Duration::from_secs(5), async {
        let mut client = loop {
            if let Ok(stream) = TcpStream::connect(address).await {
                break stream;
            }
            anyhow::ensure!(daemon.try_wait()?.is_none(), "local daemon exited before binding");
            sleep(Duration::from_millis(10)).await;
        };
        let (mut upstream, _) = target.accept().await?;
        for count in 1..=2 {
            client.write_all(b"a").await?;
            assert_eq!(upstream.read_u8().await?, b'a');
            let status: Value = serde_json::from_str(&read_status(&state, true).await?)?;
            assert_eq!(status["up"], count);
            assert_eq!(status["roles"][0]["up"], count);
            assert_eq!(status["online"], 1);
        }
        daemon.kill().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[cfg(unix)]
#[tokio::test]
async fn stale_socket_recovery_preserves_regular_files() -> Result<()> {
    use tokio::{
        net::UnixStream,
        time::{Duration, sleep, timeout},
    };
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let state = StateDir::open(&path)?;
    let socket = path.join("status.sock");
    // A real crash leaves the socket on disk. Waiting for the child to
    // exit avoids sharing a transient listener with concurrent CLI tests.
    let mut child = tokio::process::Command::from(cli(&path))
        .args(["run", "--snapshot", "../../protocol/v1/testdata/config.idle.json"])
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    timeout(Duration::from_secs(5), async {
        while UnixStream::connect(&socket).await.is_err() {
            anyhow::ensure!(child.try_wait()?.is_none(), "local daemon exited before binding");
            sleep(Duration::from_millis(10)).await;
        }
        child.kill().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let status = RuntimeStatus::default();
    let server = Server::start(&state, &path, status.clone())?;
    std::fs::remove_file(&socket)?;
    std::fs::write(&socket, "preserve")?;
    drop(server);
    assert!(Server::start(&state, &path, status).is_err());
    assert_eq!(std::fs::read_to_string(socket)?, "preserve");
    Ok(())
}

#[tokio::test]
async fn service_socket_is_private_and_speaks_http_for_status_users_and_health() -> Result<()> {
    use abyssd::cli::User;
    let temp = tempfile::tempdir()?;
    let state = StateDir::open(temp.path().join("state"))?;
    #[cfg(unix)]
    let socket = temp.path().join("run/status.sock");
    #[cfg(windows)]
    let socket = std::path::PathBuf::from(format!(r"\\.\pipe\abyss-test-{}", uuid::Uuid::new_v4()));
    let status = RuntimeStatus::new("warn".into());
    let _endpoint = Server::bind(&state, &socket, status.clone())?;
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&socket.metadata()?.permissions()) & 0o777,
        0o600
    );
    assert_eq!(status.log_level(), "warn");
    status.set_info(json!({"role":"exit_node","node_id":"example","online":1,"generation":1}));
    status.set_info(json!({"online":2,"last_report_ok":"2026-12-28T22:21:40Z"}));
    let user = |id: &str| User {
        id: id.into(),
        connections: 2,
        up: 1024,
        down: 12,
        expires_at: 0,
    };
    status.set_users(vec![user("b"), user("a")]);
    let http = reqwest::Client::builder().no_proxy();
    #[cfg(unix)]
    let http = http.unix_socket(socket.clone()).build()?;
    #[cfg(windows)]
    let http = http.windows_named_pipe(socket.clone()).build()?;
    assert_eq!(http.get("http://unix/v1/healthz").send().await?.text().await?, "ok\n");
    assert_eq!(http.post("http://unix/v1/users").send().await?.status(), 405);
    assert_eq!(http.get("http://unix/v1/unknown").send().await?.status(), 404);
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_abyssd"));
    cmd.args(["status", "-s"]).arg(&socket);
    let response = cmd.arg("--json").output().await?;
    assert!(response.status.success());
    let info: Value = serde_json::from_slice(&response.stdout)?;
    assert_eq!(info["role"], "exit_node");
    assert_eq!(info["online"], 2);
    assert!(info["started_at"].is_string());
    let response = cmd.arg("--users").output().await?;
    assert!(response.status.success());
    let users: Value = serde_json::from_slice(&response.stdout)?;
    assert_eq!(
        users[0],
        json!({"id":"a","connections":2,"up":1024,"down":12,"expires_at":0})
    );
    assert_eq!(users[1]["id"], "b");
    Ok(())
}

#[cfg(unix)]
#[test]
fn unit_auto_detects_installed_devices_without_creating_state() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("agent");
    let service = cli(&path).arg("unit").output()?;
    assert!(service.status.success());
    assert!(!path.exists());
    let device = cli(&path).args(["unit", "--device"]).output()?;
    assert!(device.status.success());
    if cfg!(target_os = "macos") {
        assert_eq!(device.stdout, include_bytes!("../../../deploy/io.abyssd.daemon.plist"));
        assert_eq!(device.stdout, service.stdout);
    } else {
        assert_eq!(service.stdout, include_bytes!("../../../deploy/abyssd.service"));
        assert_eq!(
            String::from_utf8(device.stdout.clone())?,
            String::from_utf8(service.stdout)?
                .replace("RuntimeDirectory=abyssd\n", "RuntimeDirectory=abyssd abyss-ipc\n")
                .replacen("[Unit]\n", "[Unit]\nWants=abyssd-guard.service\n", 1)
        );
        let guard = cli(&path).args(["unit", "--guard"]).output()?;
        assert_eq!(guard.stdout, include_bytes!("../../../deploy/abyssd-guard.service"));
    }
    let state = StateDir::open(&path)?;
    join_computer(&state)?;
    let automatic = cli(&path).arg("unit").output()?;
    assert!(automatic.status.success());
    assert_eq!(automatic.stdout, device.stdout);
    for args in [
        &["join", "--device", "-"][..],
        &["join", "--url", ""],
        &["join", "--url", "https://example", "secret"],
        &["status", "-s", ""],
    ] {
        let usage = cli(&path).args(args).output()?;
        assert_eq!(usage.status.code(), Some(2));
        assert!(!String::from_utf8(usage.stderr)?.contains("secret"));
    }
    let conflict = cli(&path).args(["join", "secret"]).output()?;
    assert_eq!(conflict.status.code(), Some(1));
    let error = String::from_utf8(conflict.stderr)?;
    assert!(error.contains("joined as a device"));
    assert!(!error.contains("secret"));
    Ok(())
}

#[tokio::test]
async fn installed_join_is_idempotent_and_default_daemon_runs_until_confirmed_deletion() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::process::Stdio;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, timeout},
    };
    let temp = tempfile::tempdir()?;
    let state_path = temp.path().join("agent");
    let config = temp.path().join("config.toml");
    let api = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", api.local_addr()?);
    let token = format!(
        "abyss-mj1.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(
            &json!({"v":1,"url":base,"key":uuid::Uuid::new_v4(),"secret":"B".repeat(43)})
        )?)
    );
    std::fs::write(
        &config,
        format!("state_dir = {state_path:?}\npanel.allow_insecure_http = true"),
    )?;
    let enrollment = include_str!("../../../protocol/v1/testdata/enroll-response.machine.json");
    let expected = token.clone();
    let server = tokio::spawn(async move {
        for i in 0..22 {
            let (mut conn, _) = api.accept().await?;
            let mut headers = vec![];
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(conn.read_u8().await?);
                assert!(headers.len() < 8192);
            }
            let head = String::from_utf8(headers)?.to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap_or("0")
                .parse()?;
            let mut body = vec![0; len];
            conn.read_exact(&mut body).await?;
            let (status, reply) = if i == 0 {
                assert!(head.starts_with("post /api/node/v1/enroll "));
                assert!(!head.contains("authorization"));
                let raw: Value = serde_json::from_slice(&body)?;
                assert!(raw["token"] == expected);
                assert!(raw["install_id"].is_string());
                (200, enrollment)
            } else {
                assert!(head.starts_with("get /api/node/v1/config "));
                (if i % 2 == 1 { 410 } else { 401 }, "")
            };
            let response = format!(
                "HTTP/1.1 {status} Answer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
            conn.write_all(response.as_bytes()).await?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let cmd = || {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_abyssd"));
        cmd.env_remove("ABYSS_JOIN_TOKEN")
            .kill_on_drop(true)
            .arg("-c")
            .arg(&config);
        cmd
    };
    timeout(Duration::from_secs(20), async {
        let mut child = cmd()
            .args(["join", "--if-changed", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{token}\r\n").as_bytes())
            .await?;
        let joined = child.wait_with_output().await?;
        assert!(joined.status.success(), "{}", String::from_utf8_lossy(&joined.stderr));
        let state = StateDir::open(&state_path)?;
        let credentials = abyss_panel::Credentials::load(&state)?;
        assert!(credentials.joined_by(&token));
        let install = state.install_id()?;
        for args in [
            vec!["join", "--if-changed", token.as_str()],
            vec!["join", "--if-changed"],
            vec!["join", "--url", &base, "--if-changed"],
        ] {
            let output = cmd().args(args).output().await?;
            assert!(output.status.success());
            let message = String::from_utf8(output.stdout)?;
            assert!(message.contains("already joined"));
            assert!(!message.contains(&token));
        }
        let result = cmd().env("ABYSS_JOIN_TOKEN", &token).arg("-v").output().await?;
        assert_eq!(
            result.status.code(),
            Some(if cfg!(target_os = "macos") { 0 } else { 3 }),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        for bytes in [result.stdout, result.stderr] {
            let text = String::from_utf8(bytes)?;
            assert!(!text.contains(&token) && !text.contains(&credentials.bearer));
        }
        assert!(state.read("credentials.json")?.is_none());
        assert_eq!(state.install_id()?, install);
        server.await??;
        Ok::<(), anyhow::Error>(())
    })
    .await?
}

#[test]
fn offline_status_explains_a_signed_removal_even_with_an_explicit_socket() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signer, SigningKey};
    let root = tempfile::tempdir()?;
    let path = root.path().join("device");
    let state = StateDir::open(&path)?;
    let config = root.path().join("daemon.toml");
    let socket = root.path().join("offline.sock");
    std::fs::write(&config, format!("state_dir = {path:?}\nstatus_socket = {socket:?}"))?;
    let key = SigningKey::from_bytes(&[7; 32]);
    let device = uuid::Uuid::new_v4();
    let network = uuid::Uuid::new_v4();
    let credentials = json!({
        "device_id":device,"network_id":network,"url":"https://example.com",
        "signer":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        "bearer":format!("abyss-dk1-{device}-{}","a".repeat(43)),
        "token_sha256":"0".repeat(64),
    });
    state.write("credentials.json", &serde_json::to_vec(&credentials)?)?;
    let map = json!({"v":1,"issued_at":1,"gone":true,"network":{"id":network},"self":{"id":device}}).to_string();
    let signature = key.sign(format!("abyss-map-v1\n{map}").as_bytes());
    let answer = abyss_protocol::DeviceMapAnswer {
        v: 1,
        map,
        revision: "removed".into(),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    state.write("map.json", &answer.encode()?)?;
    for explicit in [true, false] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_abyssd"));
        command.args(["status", "-c"]).arg(&config);
        if explicit {
            command.arg("-s").arg(&socket);
        }
        let response = command.output()?;
        assert_eq!(response.status.code(), Some(1));
        assert!(response.stdout.is_empty());
        assert_eq!(response.stderr, b"Error  this computer was removed from the network\n");
    }
    state.remove("map.json")?;
    let response = Command::new(env!("CARGO_BIN_EXE_abyssd"))
        .args(["status", "-c"])
        .arg(config)
        .arg("-s")
        .arg(socket)
        .output()?;
    assert_eq!(response.status.code(), Some(1));
    assert!(!String::from_utf8(response.stderr)?.contains("removed"));
    Ok(())
}

#[tokio::test]
async fn status_json_filters_unrecognized_fields_and_rejects_wrong_types() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    let state = StateDir::open(&path)?;
    let status = RuntimeStatus::default();
    let _server = Server::start(&state, &path, status.clone())?;
    status.set_info(json!({
        "role":"forwarder", "upstream":"exit.example:443", "generation":42,
        "public_key":"", "unheard_of":"SENSITIVE"
    }));
    let printed: Value = serde_json::from_str(&read_status(&path, true).await?)?;
    assert_eq!(printed["generation"], 42);
    assert!(printed.get("public_key").is_none());
    assert!(printed.get("unheard_of").is_none());
    status.set_info(json!({"generation":"42"}));
    let rejected = tokio::process::Command::from(cli(&path))
        .args(["status", "--json"])
        .kill_on_drop(true)
        .output()
        .await?;
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    assert!(!String::from_utf8(rejected.stderr)?.contains("SENSITIVE"));
    Ok(())
}

#[tokio::test]
async fn enrollment_errors_explain_spent_keys_and_older_panels_without_printing_a_secret() -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, timeout},
    };
    let root = tempfile::tempdir()?;
    let address = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", address.local_addr()?);
    let key = format!(
        "abyss-mj1.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
            "v":1,"url":url,"key":uuid::Uuid::new_v4(),"secret":"C".repeat(43)
        }))?)
    );
    for (args, code, expected) in [
        (vec!["join", &key], 403, "unknown, expired or spent join key"),
        (
            vec!["join", "--device", "--url", &url],
            404,
            "this panel has no private networks yet",
        ),
    ] {
        let mut cmd = tokio::process::Command::from(cli(&root.path().join("state")));
        cmd.args(args).kill_on_drop(true);
        let panel = async {
            let (mut conn, _) = address.accept().await?;
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(conn.read_u8().await?);
                anyhow::ensure!(req.len() <= 8192);
            }
            let length: usize = String::from_utf8(req)?
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse()?;
            conn.read_exact(&mut vec![0; length]).await?;
            let reply = format!(
                "HTTP/1.1 {code} Refused\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{key}",
                key.len()
            );
            conn.write_all(reply.as_bytes()).await?;
            Ok::<(), anyhow::Error>(())
        };
        let (result, served) = timeout(Duration::from_secs(8), async { tokio::join!(cmd.output(), panel) }).await?;
        served?;
        let result = result?;
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let message = String::from_utf8(result.stderr)?;
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains(&key));
    }
    Ok(())
}

/// The last call to the panel looks up its name. That thread cannot be
/// cancelled and lives for ten seconds, as long as systemd waits.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs root in new network and mount namespaces, see docs/mesh.md"]
async fn a_silent_name_server_does_not_hold_up_the_end_of_a_computer() -> Result<()> {
    use tokio::{
        net::UdpSocket,
        time::{Duration, timeout},
    };
    for ns in ["net", "mnt"] {
        assert_ne!(
            std::fs::read_link(format!("/proc/self/ns/{ns}"))?,
            std::fs::read_link(format!("/proc/1/ns/{ns}"))?
        );
    }
    let root = tempfile::tempdir()?;
    for (name, text) in [
        ("resolv.conf", "nameserver 127.0.0.1\n"),
        ("nsswitch.conf", "hosts: files dns\n"),
    ] {
        let file = root.path().join(name);
        std::fs::write(&file, text)?;
        let target = std::fs::canonicalize(Path::new("/etc").join(name))?;
        let mount = Command::new("mount").arg("--bind").arg(file).arg(target).status()?;
        assert!(mount.success());
    }
    let server = UdpSocket::bind("127.0.0.1:53").await?;
    let path = root.path().join("state");
    let state = StateDir::open(&path)?;
    join_computer(&state)?;
    let key = json!({"private_key":"ERERERERERERERERERERERERERERERERERERERERERE","listen_port":45999});
    state.write("wireguard.json", &serde_json::to_vec(&key)?)?;
    let mut daemon = tokio::process::Command::from(cli(&path))
        .arg("device")
        .kill_on_drop(true)
        .spawn()?;
    timeout(Duration::from_secs(5), server.recv_from(&mut [0; 512])).await??;
    let id = daemon.id().unwrap().to_string();
    assert!(Command::new("kill").args(["-TERM", &id]).status()?.success());
    // Two seconds are for the panel.
    let ended = timeout(Duration::from_secs(4), daemon.wait()).await??;
    assert!(ended.success());
    Ok(())
}

#[test]
fn exit_import_rejects_oversize_input_instead_of_importing_a_prefix() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let input = temp.path().join("input");
    std::fs::write(&input, "x".repeat(abyss_ipc::MAX_REQUEST + 1))?;
    let result = cli(temp.path())
        .args(["exit", "import"])
        .stdin(std::fs::File::open(input)?)
        .output()?;
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8(result.stderr)?.contains("exceeds 1 MiB"));
    Ok(())
}

#[tokio::test]
async fn the_ipc_client_observes_the_running_computer_and_its_exit_controller() -> Result<()> {
    use abyss_ipc::{Client, Error, ExitStatus, Status};

    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("state");
    let state = StateDir::open(&dir)?;
    join_computer(&state)?;
    let exit = abyssd::exit::Exit::start(&state).await;
    let runtime = RuntimeStatus::default();
    runtime.set_exit(Some(exit.handle.clone()));
    let _server = Server::start(&state, &dir, runtime.clone())?;
    let client = Client::at(dir.join("status.sock"))?;
    client.health().await?;
    assert_eq!(client.internet().await?, ExitStatus::default());
    runtime.set_info(json!({"name":"test", "address":"100.64.0.1", "map":{"ended":false}}));
    let Status::Device(device) = client.status().await? else {
        panic!("Expected a Mesh computer")
    };
    assert_eq!(device.name, "test");
    assert!(!device.map.unwrap().ended);
    assert_eq!(client.users().await, Err(Error::Unsupported));
    assert_eq!(client.exit_auto().await, Err(Error::NoExits));
    assert_eq!(client.exit_use("absent").await, Err(Error::UnknownExit));
    client.exit_off().await?;
    assert_eq!(client.internet().await?, ExitStatus::default());
    exit.stop().await;
    Ok(())
}

#[tokio::test]
async fn the_second_service_shares_only_a_summary_on_the_main_socket() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("agent");
    let state = StateDir::open(&path)?;
    let socket = path.join("status.sock");
    let status = RuntimeStatus::default();
    let service = status.companion();
    join_computer(&state)?;
    service.set_info(json!({
        "roles":[{"role":"exit_node","listen":"127.0.0.1:443","users":123},{"role":"edge","listen":""}],
        "online":123,"users":123,"public_key":"private-value","listen":"secret"
    }));
    {
        let _server = Server::start(&state, &path, status)?;
        let client = abyss_ipc::Client::at(&socket)?;
        let data = client.status_document().await?;
        assert_eq!(data["server_functions"], json!(["exit_node"]));
        for key in ["users", "listen", "public_key", "online", "roles"] {
            assert!(data.get(key).is_none());
        }
        assert!(client.users().await.is_err());
    }
    let mut machine: Value = serde_json::from_slice(include_bytes!(
        "../../../protocol/v1/testdata/enroll-response.machine.json"
    ))?;
    machine["url"] = json!("https://panel.example");
    machine["token_sha256"] = json!("b".repeat(64));
    state.write("credentials.json", &serde_json::to_vec(&machine)?)?;
    let network = RuntimeStatus::default();
    network
        .companion()
        .set_info(json!({"address":"100.64.0.1","peers":[{"name":"secret"}],"relays":[{},{}]}));
    // A pipe of Windows is free once the tasks of the server before have ended.
    let mut server = Server::start(&state, &path, network.clone());
    for _ in 0..50 {
        if server.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        server = Server::start(&state, &path, network.clone());
    }
    let _server = server?;
    let data = abyss_ipc::Client::at(&socket)?.status_document().await?;
    assert_eq!(data["mesh_address"], "100.64.0.1");
    assert_eq!(data["mesh_peers"], 1);
    assert_eq!(data["mesh_relays"], 2);
    assert!(!data.to_string().contains("secret"));
    Ok(())
}
