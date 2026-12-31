use abyssd::{
    cli::Options,
    settings::{DEFAULT_STATE, Settings},
};
use anyhow::Result;
use clap::Parser;
use std::{fs, net::Ipv4Addr, path::PathBuf};

fn load(text: &str, flags: &[&str]) -> Result<Settings> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent.toml");
    fs::write(&path, text)?;
    let options = Options::try_parse_from(
        ["abyssd", "--config", path.to_str().unwrap()]
            .into_iter()
            .chain(flags.iter().copied()),
    )?;
    Settings::load(&options)
}

#[test]
fn defaults_and_cli_overrides() -> Result<()> {
    let args = Options::try_parse_from(["abyssd", "run"])?;
    let defaults = Settings::load(&args)?;
    assert_eq!(defaults.state_dir, PathBuf::from(abyssd::settings::DEFAULT_STATE));
    assert_eq!(
        defaults.status_socket,
        Some(PathBuf::from(abyssd::settings::DEFAULT_SOCKET))
    );
    assert_eq!(defaults.run.address(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(defaults.run.acme_directory.as_deref(), Some(""));
    let local = load("", &["run"])?;
    assert_eq!(local.state_dir, PathBuf::from(DEFAULT_STATE));
    assert_eq!(local.run.address(), Ipv4Addr::LOCALHOST);
    assert_eq!(defaults.run.edge_port, 443);
    let toml = r#"
        state_dir = "/var/lib/other"
        ca = "/etc/abyss/panel.pem"
        panel = "https://example.org"
        hostname = "workstation"
        [run]
        listen = "::1"
        edge_port = 7000
        acme_directory = "https://ca.example.org/directory"
    "#;
    let conf = load(toml, &["run", "--edge-port", "8443", "--state-dir", "/tmp/test"])?;
    assert_eq!(conf.state_dir, PathBuf::from("/tmp/test"));
    assert_eq!(conf.ca, Some(PathBuf::from("/etc/abyss/panel.pem")));
    assert_eq!(conf.run.edge_port, 8443);
    assert_eq!(conf.run.address(), std::net::Ipv6Addr::LOCALHOST);
    assert_eq!(
        conf.run.acme_directory.as_deref(),
        Some("https://ca.example.org/directory")
    );
    let conf = load(toml, &["join", "--panel", "https://localhost", "--device"])?;
    assert_eq!(conf.panel.as_deref(), Some("https://localhost"));
    assert_eq!(conf.hostname(), "workstation");
    Ok(())
}

#[test]
fn rejects_lab_exposure_unknown_fields_and_invalid_values() {
    let args = ["run", "--snapshot", "snapshot.json", "--lab-private"];
    assert!(load("[run]\nlisten='0.0.0.0'", &args).is_err());
    for input in [
        "secret='sensitive'",
        "[run]\nlab_private=true",
        "[run]\nedge_port=0",
        "[run]\nlisten='sensitive'",
        "[run]\nedge_port=99999",
        "panel='sensitive",
        "stateDir='sensitive'",
        "run='sensitive'",
        "[[run]]\nedge_port=1",
        "hostname='sensitive'\nhostname='sensitive'",
    ] {
        let error = load(input, &["run"]).err().expect("invalid configuration accepted");
        assert!(!format!("{error:#}").contains("sensitive"));
    }
}

#[test]
fn accepts_partial_tables_dotted_keys_and_byte_order_marks() -> Result<()> {
    for input in ["[run]", "run={}", "\u{feff}", "\u{feff}\u{feff}[run]"] {
        assert_eq!(load(input, &["run"])?.run.edge_port, 443);
    }
    for input in ["run.edge_port=8443", "run={edge_port=8443}", "[run]\nedge_port=0x20fb"] {
        let conf = load(input, &["run"])?;
        assert_eq!(conf.run.edge_port, 8443);
        assert_eq!(conf.state_dir, PathBuf::from(DEFAULT_STATE));
        assert!(conf.run.listen.is_none() && conf.run.acme_directory.is_none());
    }
    Ok(())
}

fn installed(raw: &str, flags: &[&str]) -> Result<Settings> {
    let temp = tempfile::tempdir()?;
    let file = temp.path().join("config.json");
    fs::write(&file, raw)?;
    let opts = Options::try_parse_from(
        ["abyssd", "-c", file.to_str().unwrap()]
            .into_iter()
            .chain(flags.iter().copied()),
    )?;
    Settings::load(&opts)
}

#[test]
fn service_config_defaults_lab_isolation_and_ca() -> Result<()> {
    let minimal = installed(r#"{"state_dir":"/var/lib/service"}"#, &[])?;
    assert!(minimal.installed);
    assert!(minimal.status_socket.is_none());
    assert_eq!(minimal.log_level, "info");
    assert_eq!(minimal.run.address(), Ipv4Addr::UNSPECIFIED);
    assert!(minimal.http.normalize("http://127.0.0.1").is_err());
    let lab = installed(
        r#"{
        "state_dir":"unit",
        "listen":"::1",
        "status_socket":"run/agent.sock",
        "log_level":"warn",
        "allow_private_destinations": true,
        "controller":{"allow_insecure_http":true,"ca_file":"ca.pem"},
        "acme_directory":"https://127.0.0.1:14000/dir"
    }"#,
        &["-v"],
    )?;
    assert_eq!(lab.status_socket, Some(PathBuf::from("run/agent.sock")));
    assert_eq!(lab.run.address(), std::net::Ipv6Addr::LOCALHOST);
    assert!(lab.allow_private_destinations);
    assert_eq!(lab.log_level, "debug");
    assert_eq!(lab.ca, Some(PathBuf::from("ca.pem")));
    assert_eq!(lab.http.normalize("http://10.0.0.202:80/")?, "http://10.0.0.202");
    assert!(lab.http.normalize("http://169.254.169.254").is_err());
    Ok(())
}

#[test]
fn strict_json_rejects_unknown_fields_and_bad_values_without_echoing() {
    for raw in [
        "{}",
        r#"{"state_dir":"/x","listen":"127.0.0.1:443"}"#,
        r#"{"state_dir":"/x","listen":"fe80::1%eth0"}"#,
        r#"{"state_dir":"/x","controller":{"url":"secret"}}"#,
        r#"{"state_dir":"/x","log_level":"secret"}"#,
        r#"{"state_dir":"/x","secret":"secret"}"#,
        r#"{"state_dir":"/x","acme_directory":"http://secret"}"#,
        r#"{"state_dir":"/x"} {}"#,
    ] {
        let error = installed(raw, &[]).err().expect("bad JSON accepted");
        assert!(!format!("{error:#}").contains("secret"));
    }
    assert!(installed(&" ".repeat((4 << 20) + 1), &[]).is_err());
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
    for field in ["mesh_gateway", "kill_switch"] {
        let json = format!(r#"{{"state_dir":"unit","{field}":true}}"#);
        assert!(installed(&json, &[]).is_err());
        assert!(load(&format!("{field}=true"), &["device"]).is_err());
    }
}
