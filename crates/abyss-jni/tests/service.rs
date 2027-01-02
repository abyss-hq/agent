#![cfg(any(target_os = "linux", target_os = "android"))]
mod common;

use abyss_jni::service::{Command, Service};
use abyss_jni::tun::Config;
use anyhow::Result;
use common::transfer;
use serde_json::{Value, json};
use std::{
    os::{fd::AsFd, unix::net::UnixDatagram},
    path::Path,
    time::Duration,
};
use tokio::time::{sleep, timeout};

const WEB: &str =
    "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@127.0.0.1:1?type=ws&security=tls&sni=example.test&path=%2Ffeed#One";
const TWO: &str = "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@127.0.0.1:1?type=ws&security=tls#Two";

async fn import(service: &mut Service, text: &str) -> Result<Value> {
    service.command(Command::Import { text: text.to_owned() }).await;
    Ok(timeout(Duration::from_secs(5), async {
        loop {
            let s = service.command(Command::Status {}).await;
            if s["importing"] == false {
                return s;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?)
}

fn send_tun(dir: &Path) -> Result<UnixDatagram> {
    let (phone, tun) = UnixDatagram::pair()?;
    tun.set_nonblocking(true)?;
    transfer(dir, &[tun.as_fd()])?;
    Ok(phone)
}

#[tokio::test]
async fn saved_choice_does_not_dial_before_consent_and_does_not_change_during_loss() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("home");
    let mut service = Service::open(&dir).await?;
    assert_eq!(service.command(Command::Connect {}).await["problem"], "not_configured");
    let imported = import(&mut service, &format!("{WEB}\n{TWO}")).await?;
    assert_eq!(imported["device"]["internet"]["exits"], json!(["One", "Two"]));
    assert_eq!(imported["import_count"], 1);
    assert!(!imported.to_string().contains("a3482e88"));
    let selected = service.command(Command::Select { name: "Two".into() }).await;
    assert_eq!(selected["device"]["internet"]["selected"], "Two");
    assert_eq!(selected["device"]["internet"]["running"], false);
    let failed = import(&mut service, WEB).await?;
    assert_eq!(failed["problem"], "import");
    assert_eq!(failed["device"]["internet"]["selected"], "Two");
    assert_eq!(failed["device"]["internet"]["exits"], json!(["One", "Two"]));
    assert_eq!(
        service.command(Command::Automatic {}).await["device"]["internet"]["automatic"],
        true
    );
    service.close().await;

    let mut service = Service::open(&dir).await?;
    let idle = service
        .command(Command::Network {
            online: true,
            addresses: vec!["192.168.66.7/24".into()],
        })
        .await;
    assert_eq!(idle["requested"], false);
    assert_eq!(idle["device"]["internet"]["selected"], "Two");
    assert_eq!(idle["device"]["internet"]["automatic"], true);
    assert_eq!(idle["device"]["internet"]["running"], false);
    assert!(idle["desired"].is_null());
    let connected = service.command(Command::Connect {}).await;
    let config = Config {
        address: None,
        internet: true,
    };
    assert_eq!(connected["desired"], json!(config));
    assert!(connected["attached"].is_null());
    assert_eq!(connected["device"]["internet"]["running"], false);
    let _first = send_tun(&dir)?;
    let rejected = service
        .command(Command::Attach {
            config: Config {
                address: Some("100.70.0.1".parse()?),
                ..config
            },
        })
        .await;
    assert_eq!(rejected["problem"], "tunnel");
    assert!(rejected["attached"].is_null());
    let _phone = send_tun(&dir)?;
    let attached = service.command(Command::Attach { config }).await;
    assert!(attached["problem"].is_null());
    assert_eq!(attached["attached"], json!(config));
    assert_eq!(service.command(Command::ClearExits {}).await["problem"], "busy");
    assert_eq!(service.command(Command::Forget {}).await["problem"], "busy");
    for online in [false, true, false] {
        let status = service
            .command(Command::Network {
                online,
                addresses: vec![],
            })
            .await;
        assert_eq!(status["requested"], true);
        assert_eq!(status["attached"], json!(config));
        assert_eq!(status["desired"], json!(config));
        assert_eq!(status["device"]["internet"]["running"], false);
    }
    let stopped = service.command(Command::Disconnect {}).await;
    assert!(stopped["attached"].is_null());
    assert!(stopped["desired"].is_null());
    assert_eq!(stopped["device"]["internet"]["selected"], "Two");
    let _late = send_tun(&dir)?;
    assert_eq!(service.command(Command::Attach { config }).await["problem"], "tunnel");
    let cleared = service.command(Command::ClearExits {}).await;
    assert!(cleared["device"]["internet"]["selected"].is_null());
    assert_eq!(cleared["device"]["internet"]["exits"], json!([]));
    assert!(!dir.join("exits").exists());
    assert!(!dir.join("exit.json").exists());
    service.close().await;
    assert!(!dir.join("vpn.sock").exists());
    Ok(())
}

#[tokio::test]
async fn a_stale_numeric_exit_name_is_not_a_position_in_the_new_list() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut service = Service::open(&temp.path().join("home")).await?;
    import(&mut service, &format!("{WEB}\n{TWO}")).await?;
    service.command(Command::Select { name: "Two".into() }).await;
    let stale = service.command(Command::Select { name: "1".into() }).await;
    assert_eq!(stale["problem"], "exit");
    assert_eq!(stale["device"]["internet"]["selected"], "Two");
    // A real display name made up of digits remains selectable.
    import(&mut service, &format!("{}\n{TWO}", WEB.replace("#One", "#2"))).await?;
    let chosen = service.command(Command::Select { name: "2".into() }).await;
    assert!(chosen["problem"].is_null());
    assert_eq!(chosen["device"]["internet"]["selected"], "2");
    service.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_input_is_never_returned_to_the_ui() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut service = Service::open(&temp.path().join("home")).await?;
    for url in [
        "http://192.168.1.3",
        "https://user:secret@example.org",
        "file:///secret",
        "https://example.org?token=secret",
    ] {
        let result = service
            .command(Command::Join {
                url: url.into(),
                name: "phone".to_owned(),
            })
            .await;
        assert_eq!(result["problem"], "address");
        assert!(!result.to_string().contains("secret"));
        assert_eq!(result["joining"], false);
    }
    for text in [
        "vless://secret@host",
        "https://user:secret@example.org",
        "http://localhost/secret",
    ] {
        let v = import(&mut service, text).await?;
        assert!(v["problem"].is_string());
        assert_eq!(v["import_count"], 0);
        assert!(!v.to_string().contains("secret"));
    }
    let too_large = service
        .command(Command::Import {
            text: "x".repeat(abyss_ipc::MAX_REQUEST + 1),
        })
        .await;
    assert_eq!(too_large["problem"], "too_large");
    assert!(serde_json::from_value::<Command>(json!({"op":"connect","text":"secret"})).is_err());
    service.close().await;
    Ok(())
}

#[tokio::test]
async fn damaged_state_stays_blocked_and_can_be_removed_offline() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("home");
    let files = abyss_core::StateDir::open(&dir)?;
    for name in ["credentials.json", "exit.json", "exits"] {
        files.write(name, b"not a usable secret")?;
    }
    let mut service = Service::open(&dir).await?;
    let status = service.command(Command::Status {}).await;
    assert!(!status.to_string().contains("secret"));
    assert_eq!(status["invalid_identity"], true);
    assert_eq!(status["registered"], false);
    assert_eq!(status["device"]["internet"]["error"], "unavailable");
    assert_eq!(service.command(Command::Dismiss {}).await["invalid_identity"], true);
    let connected = service.command(Command::Connect {}).await;
    assert_eq!(connected["desired"]["internet"], true);
    assert_eq!(connected["device"]["internet"]["running"], false);
    assert_eq!(service.command(Command::ClearExits {}).await["problem"], "busy");
    service.command(Command::Disconnect {}).await;
    let forgotten = service.command(Command::Forget {}).await;
    assert_eq!(forgotten["invalid_identity"], false);
    assert_eq!(forgotten["device"]["internet"]["selected"], "");
    let cleared = service.command(Command::ClearExits {}).await;
    assert!(cleared["device"]["internet"]["selected"].is_null());
    assert!(cleared["device"]["internet"]["error"].is_null());
    service.close().await;
    for name in ["credentials.json", "exit.json", "exits"] {
        assert!(!dir.join(name).exists());
    }
    Ok(())
}
