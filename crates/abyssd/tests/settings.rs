use abyssd::{
    cli::Options,
    settings::{DEFAULT_SOCKET, Settings, default_state},
};
use anyhow::Result;
use clap::Parser;
use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

fn load(text: &str, flags: &[&str]) -> Result<Settings> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.toml");
    fs::write(&path, text)?;
    let file = ["abyssd", "--config", path.to_str().unwrap()];
    Settings::load(&Options::try_parse_from(file.iter().chain(flags))?)
}

#[test]
fn an_empty_file_has_the_defaults_of_the_service() -> Result<()> {
    let example = include_str!("../../../deploy/config.toml");
    for conf in [load("", &[])?, load("\u{feff}", &["run"])?, load(example, &[])?] {
        assert!(conf.installed);
        assert_eq!(conf.log_level, "info");
        assert_eq!(
            (conf.run.listen, conf.run.edge_port),
            (Ipv4Addr::UNSPECIFIED.into(), 443)
        );
        assert_eq!(conf.run.acme_directory.as_deref(), Some(""));
        assert!(conf.ca.is_none() && !conf.allow_private_destinations);
        // Whose machine it is decides then.
        assert_eq!(conf.monitor, None);
        assert!(conf.http.normalize("http://127.0.0.1").is_err());
        if cfg!(any(target_os = "linux", windows)) {
            assert_eq!(conf.state_dir, default_state());
            assert_eq!(conf.status_socket.as_deref(), Some(Path::new(DEFAULT_SOCKET)));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn only_unprivileged_status_reads_use_the_desktop_socket_by_default() -> Result<()> {
    let private = Some(Path::new(DEFAULT_SOCKET));
    let read = if rustix::process::geteuid().is_root() {
        private
    } else {
        Some(Path::new(abyss_ipc::DESKTOP_SOCKET))
    };
    for args in [&["status"][..], &["status", "--json"], &["exit", "list"]] {
        assert_eq!(load("", args)?.status_socket.as_deref(), read);
        assert!(load("status_socket = ''", args)?.status_socket.is_none());
        let other = load("status_socket = '/tmp/other.sock'", args)?;
        assert_eq!(other.status_socket.as_deref(), Some(Path::new("/tmp/other.sock")));
    }
    for args in [
        &["device"][..],
        &["status", "--users"],
        &["status", "-s", DEFAULT_SOCKET],
        &["exit", "list", "-s", DEFAULT_SOCKET],
        &["exit", "import"],
        &["exit", "off"],
    ] {
        assert_eq!(load("", args)?.status_socket.as_deref(), private);
    }
    let manual = load("", &["--state-dir", "/tmp/own", "status"])?;
    assert_eq!(manual.status_socket.as_deref(), Some(Path::new("/tmp/own/status.sock")));
    Ok(())
}

#[test]
fn every_example_in_the_file_is_a_real_key() -> Result<()> {
    let example = include_str!("../../../deploy/config.toml");
    let all: String = example
        .lines()
        .map(|line| match line.strip_prefix('#') {
            Some(key) if !key.starts_with(' ') => format!("{key}\n"),
            _ => format!("{line}\n"),
        })
        .collect();
    let conf = load(&all, &[])?;
    assert!(conf.ca.is_some() && conf.run.acme_directory.is_some_and(|url| !url.is_empty()));
    assert_eq!(conf.monitor, Some(true));
    Ok(())
}

#[test]
fn the_file_and_the_flags_over_it() -> Result<()> {
    let text = r#"
        state_dir = "/var/lib/other"
        listen = "::1"
        edge_port = 7000
        log_level = "warn"
        allow_private_destinations = true
        monitor = false
        acme_directory = "https://ca.example.org/directory"
        [panel]
        ca_file = "ca.pem"
        allow_insecure_http = true
    "#;
    let conf = load(text, &["run"])?;
    assert_eq!(conf.state_dir, Path::new("/var/lib/other"));
    assert_eq!(conf.status_socket, Some(PathBuf::from("/var/lib/other/status.sock")));
    assert_eq!(
        (conf.run.listen, conf.run.edge_port),
        (Ipv6Addr::LOCALHOST.into(), 7000)
    );
    let ca = conf.run.acme_directory.as_deref();
    assert_eq!(ca, Some("https://ca.example.org/directory"));
    assert_eq!(
        (conf.log_level.as_str(), conf.allow_private_destinations),
        ("warn", true)
    );
    assert_eq!(conf.ca, Some(PathBuf::from("ca.pem")));
    assert_eq!(conf.monitor, Some(false));
    assert_eq!(conf.http.normalize("http://10.0.0.202:80/")?, "http://10.0.0.202");
    assert!(conf.http.normalize("http://169.254.169.254").is_err());
    let flags = [
        "-v",
        "--ca",
        "own.pem",
        "--state-dir",
        "/tmp/test",
        "run",
        "--edge-port",
        "8443",
    ];
    let conf = load(text, &flags)?;
    assert_eq!((conf.log_level.as_str(), conf.run.edge_port), ("debug", 8443));
    assert_eq!(conf.ca, Some(PathBuf::from("own.pem")));
    assert_eq!(conf.status_socket, Some(PathBuf::from("/tmp/test/status.sock")));
    let join = [
        "join",
        "--panel",
        "https://localhost",
        "--device",
        "--hostname",
        "workstation",
    ];
    let conf = load(text, &join)?;
    assert_eq!(conf.panel.as_deref(), Some("https://localhost"));
    assert_eq!(conf.hostname(), "workstation");
    assert!(load("status_socket = ''", &[])?.status_socket.is_none());
    Ok(())
}

#[test]
fn a_run_by_hand_opens_nothing_to_others() -> Result<()> {
    let options = Options::try_parse_from(["abyssd", "--state-dir", "/tmp/own", "run"])?;
    let conf = Settings::load(&options)?;
    assert!(!conf.installed && conf.run.acme_directory.is_none());
    assert_eq!(conf.run.listen, Ipv4Addr::LOCALHOST);
    assert_eq!(conf.status_socket, Some(PathBuf::from("/tmp/own/status.sock")));
    assert!(conf.http.normalize("http://127.0.0.1").is_ok());
    assert!(conf.http.normalize("http://10.0.0.1").is_err());
    Ok(())
}

#[test]
fn a_mistake_is_named_by_its_line_and_never_quoted() {
    for (line, text) in [
        (1, "secret = 'sensitive'"),
        (2, "edge_port = 443\nedge_port = 'sensitive'"),
        (3, "\n[panel]\nurl = 'sensitive'"),
        (2, "log_level = 'info'\nlisten = 'sensitive'"),
        (1, "listen = '127.0.0.1:443'"),
        (1, "listen = 'fe80::1%eth0'"),
        (1, "edge_port = 99999"),
        (2, "\nca_file = 'sensitive"),
        (1, "sensitive"),
        (1, "{\"state_dir\": \"sensitive\"}"),
    ] {
        let error = format!("{:#}", load(text, &["run"]).err().expect(text));
        assert!(error.contains(&format!("config.toml, line {line}:")), "{text}: {error}");
        assert!(!error.contains("sensitive"), "{error}");
    }
    for text in [
        "state_dir = ''",
        "edge_port = 0",
        "log_level = 'sensitive'",
        "acme_directory = 'http://sensitive'",
        "panel.ca_file = ''",
    ] {
        let error = format!("{:#}", load(text, &["run"]).err().expect(text));
        assert!(!error.contains("sensitive"), "{error}");
    }
    assert!(load(&" ".repeat((4 << 20) + 1), &[]).is_err());
    let lab = ["run", "--snapshot", "snapshot.json", "--lab-private"];
    assert!(load("listen = '0.0.0.0'", &lab).is_err());
}

#[test]
fn a_computer_is_no_gateway_and_an_exit_is_no_setting() {
    for command in [
        &["abyssd", "exit"][..],
        &["abyssd", "kill-switch", "on"],
        &["abyssd", "exit", "on"],
        &["abyssd", "device", "--gateway"],
    ] {
        assert!(Options::try_parse_from(command).is_err());
    }
    for key in ["mesh_gateway", "kill_switch"] {
        assert!(load(&format!("{key} = true"), &["device"]).is_err());
    }
}
