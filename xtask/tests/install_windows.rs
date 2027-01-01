//! The installer on a real Windows computer: the service, its files and its
//! rights, an update, a new version that does not run, and the removal.
#![cfg(windows)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

fn powershell(script: &str) -> (bool, String) {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text.into_owned())
}

/// As people run it: a text from the internet, with its own exit code.
fn install(script: &Path, args: &str) -> (bool, String) {
    powershell(&format!(
        "& ([scriptblock]::Create([IO.File]::ReadAllText('{}'))) {args}; exit $LASTEXITCODE",
        script.display()
    ))
}

fn service() -> String {
    powershell("(Get-Service abyssd -ErrorAction SilentlyContinue).Status")
        .1
        .trim()
        .to_owned()
}

/// Joined to a panel that nobody runs. The agent waits for it.
fn join(state: &Path) {
    let map: serde_json::Value =
        serde_json::from_str(include_str!("../../protocol/v1/testdata/device-enrolled.laptop.json")).unwrap();
    let credentials = serde_json::json!({
        "url": "https://panel.invalid", "signer": map["signer"], "device_id": map["device_id"],
        "network_id": map["network"]["id"], "bearer": map["access_token"], "token_sha256": "a".repeat(64),
    });
    let key = serde_json::json!({"private_key": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws", "listen_port": 41641});
    fs::write(state.join("credentials.json"), credentials.to_string()).unwrap();
    fs::write(state.join("wireguard.json"), key.to_string()).unwrap();
}

#[test]
#[ignore = "installs the agent on this computer: needs an administrator, and the packages in dist/agent"]
fn install_update_and_remove() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let (script, dist) = (root.join("deploy/install.ps1"), root.join("dist/agent"));
    let programs = PathBuf::from(r"C:\Program Files\Abyss");
    let state = PathBuf::from(r"C:\ProgramData\Abyss");
    assert!(!programs.exists() && !state.exists(), "another agent is installed");
    let (_, path) = powershell("[Environment]::GetEnvironmentVariable('Path', 'Machine')");
    let args = format!("-Url https://panel.invalid -From '{}'", dist.display());

    // The program makes the directory private and then refuses the address.
    let (joined, text) = install(&script, &args);
    assert!(!joined && text.contains("did not join"), "{text}");
    assert!(!programs.exists() && service().is_empty());
    assert!(!powershell("icacls C:\\ProgramData\\Abyss").1.contains("Users"));
    join(&state);

    for _ in 0..2 {
        let (installed, text) = install(&script, &args);
        assert!(installed && text.contains("runs as the service abyssd"), "{text}");
        assert_eq!(service(), "Running");
    }
    let mut files: Vec<_> = fs::read_dir(&programs)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, ["abyss.exe", "abyssd.exe", "wintun.dll"]);
    let status = Command::new(programs.join("abyss.exe"))
        .args(["status", "--json"])
        .output()
        .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["kind"], "device");
    let (_, rules) = powershell("(Get-NetFirewallRule -Group Abyss).Name -join ' '");
    assert!(rules.contains("abyss-agent") && rules.contains("abyss-mesh"), "{rules}");

    // A crash is no end. Windows starts the service again after 5 seconds.
    powershell("taskkill /f /im abyssd.exe");
    let start = Instant::now();
    while service() != "Running" {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the service did not come back"
        );
        sleep(Duration::from_millis(500));
    }

    // The new version joins and then does not start. The one before runs again.
    let text = fs::read_to_string(&script).unwrap();
    let switch = "            Switch-Files $names 'new' 'old'\n";
    assert!(text.contains(switch));
    let broken = std::env::temp_dir().join("abyss-broken.ps1");
    let copy = format!("{switch}            Copy-Item C:\\Windows\\System32\\whoami.exe $agent -Force\n");
    fs::write(&broken, text.replace(switch, &copy)).unwrap();
    let (installed, text) = install(&broken, &args);
    assert!(!installed && text.contains("the one before runs again"), "{text}");
    assert_eq!(service(), "Running");
    assert!(fs::metadata(programs.join("abyssd.exe")).unwrap().len() > 1 << 20);

    let (removed, text) = install(&script, "-Uninstall -Purge");
    assert!(removed, "{text}");
    assert!(!programs.exists() && !state.exists() && service().is_empty());
    assert!(
        powershell("@(Get-NetFirewallRule -Group Abyss -ErrorAction SilentlyContinue).Count")
            .1
            .trim()
            == "0"
    );
    assert_eq!(
        powershell("[Environment]::GetEnvironmentVariable('Path', 'Machine')").1,
        path
    );
}
