//! Exercise the installer on a fake filesystem. No privilege, network,
//! host account, systemd or sysctl access. PATH contains only fixture tools.
#![cfg(target_os = "linux")]

use std::{
    fs, io,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

fn executable(path: &Path, body: &str) -> io::Result<()> {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

fn fixture(root: &Path) -> io::Result<()> {
    for dir in ["tools", "systemd", "units", "sysctl", "state", "agent"] {
        fs::create_dir(root.join(dir))?;
    }
    let tools = root.join("tools");
    for exe in [
        "flock",
        "cat",
        "sha256sum",
        "sed",
        "mkdir",
        "mktemp",
        "mv",
        "chmod",
        "ln",
        "rm",
    ] {
        symlink(format!("/usr/bin/{exe}"), tools.join(exe))?;
    }
    for exe in ["sleep", "systemctl", "useradd"] {
        executable(&tools.join(exe), "exit 0")?;
    }
    executable(&tools.join("id"), "echo 0")?;
    executable(&tools.join("install"), r#"[ "$1" = -d ] && [ "$8" = "$ROOT/state" ]"#)?;
    executable(
        &tools.join("uname"),
        r#"case "$1" in -m) echo x86_64;; -s) echo Linux;; esac"#,
    )?;
    executable(
        &tools.join("runuser"),
        r#"[ "$1 $2 $3" = "-u abyssd --" ]; shift 3; exec "$@""#,
    )?;
    executable(
        &tools.join("curl"),
        r#"while [ "$1" != -o ]; do shift; done
case "$3" in
https://panel.invalid/agent/managed-updates.py) file="$ROOT/managed-updates.py" ;;
https://github.com/abyss-hq/agent/releases/latest/download/*) file="$ROOT/agent/${3##*/}" ;;
*) exit 1 ;;
esac
if [ "$2" = - ]; then cat "$file"; else cat "$file" >"$2"; fi"#,
    )?;
    executable(
        &tools.join("python3"),
        r#"[ "$1" = -I ] && [ "$3" = --enable ] && [ "$4" = https://panel.invalid ] && [ ! -e "$ROOT/manual" ] && [ ! -e "$ROOT/personal" ] && echo confirmed >"$ROOT/updates.json""#,
    )?;
    fs::write(
        root.join("managed-updates.py"),
        include_bytes!("../../deploy/managed-updates.py"),
    )?;
    let candidate = root.join("candidate");
    executable(
        &candidate,
        r#"case "$1" in
unit)
    echo "Abyss $*"
    [ "$*" != "unit --device" ] || echo Wants=abyssd-guard.service ;;
exit)
    [ "$2" = recover ] && [ ! -e "$ROOT/deny" ]
    rm "$ROOT/state/exit.json" ;;
join)
    [ "$2" = --if-changed ]
    if [ "$3" = - ]; then
        read -r key; [ "$key" = abyss-mj1.test ]
    else
        [ "$3" != --device ] || shift
        [ "$3 $4" = "--url https://panel.invalid" ]
    fi
    [ ! -e "$ROOT/deny" ]
    if [ -e "$ROOT/personal" ]; then
        echo '{"device_id":"test"}' >"$ROOT/state/credentials.json"
    else
        echo '{}' >"$ROOT/state/credentials.json"
    fi ;;
*) exit 1 ;;
esac"#,
    )?;
    xtask::package(&candidate, &root.join("agent"), "abyssd-linux-amd64")?;
    let mut script = include_str!("../../deploy/install.sh").to_owned();
    for (key, path) in [
        ("bin_dir", "bin"),
        ("unit_dir", "units"),
        ("state_dir", "state"),
        ("update_lock", "update.lock"),
        ("update_binding", "updates.json"),
        ("python", "tools/python3"),
        ("systemd_dir", "systemd"),
        ("sysctl_file", "sysctl/agent.conf"),
        ("sysctl_dirs", "sysctl"),
        ("sysctl_conf", "conf"),
        ("tw_reuse", "tw_reuse"),
        ("polkit_dir", "polkit"),
        ("mac_state_dir", "state"),
        ("mac_unit_dir", "units"),
        ("mac_log", "mac.log"),
    ] {
        let current = script
            .lines()
            .find(|s| s.starts_with(&format!("{key}=")))
            .unwrap()
            .to_owned();
        script = script.replacen(&current, &format!("{key}=\"$ROOT/{path}\""), 1);
    }
    script = script.replace("PATH=$PATH:/usr/sbin:/sbin", "PATH=$ROOT/tools");
    assert!(
        !script
            .lines()
            .filter(|line| !line.starts_with(char::is_whitespace))
            .any(|line| line.split_once('=').is_some_and(|(_, s)| s.starts_with('/')))
    );
    fs::write(root.join("install.sh"), script)
}

fn install(root: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new("/bin/sh")
        .env_clear()
        .env("ROOT", root)
        .env("PATH", root.join("tools"))
        .current_dir(root)
        .arg("install.sh")
        .args(args)
        .output()
}

#[test]
fn installing_an_update_keeps_the_previous_agent_on_checksum_or_join_failure() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fixture(root)?;
    let first = install(root, &["--url", "https://panel.invalid/"])?;
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    assert!(String::from_utf8_lossy(&first.stdout).contains("no functions yet. An admin can switch them on"));
    assert_eq!(fs::read_link(root.join("bin/abyss"))?, Path::new("abyssd"));
    assert_eq!(fs::read_to_string(root.join("units/abyssd.service"))?, "Abyss unit\n");
    let agent = root.join("bin/abyssd");
    let saved = fs::read(&agent)?;
    let local = root.join("agent");
    let offline = ["--from", local.to_str().unwrap(), "abyss-mj1.test"];
    let second = install(root, &offline)?;
    assert!(second.status.success(), "{}", String::from_utf8_lossy(&second.stderr));
    // An update with the same key joins nothing, and the server may have functions by now.
    assert!(String::from_utf8_lossy(&second.stdout).contains("joined as before"));
    fs::write(root.join("agent/abyssd-linux-amd64"), "bad checksum")?;
    let failed = install(root, &offline)?;
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("checksum"));
    assert_eq!(fs::read(&agent)?, saved);
    fs::write(root.join("deny"), "")?;
    xtask::package(&root.join("candidate"), &root.join("agent"), "abyssd-linux-amd64")?;
    let refused = install(root, &offline)?;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("did not join"));
    assert_eq!(fs::read(&agent)?, saved);
    assert!(install(root, &["--uninstall"])?.status.success());
    assert!(!agent.exists());
    assert!(root.join("state/credentials.json").exists());
    assert!(install(root, &["--uninstall", "--purge"])?.status.success());
    assert!(!root.join("state").exists());
    Ok(())
}

#[test]
fn the_approval_can_choose_a_personal_device_without_a_flag() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fixture(root)?;
    fs::write(root.join("personal"), "")?;
    let installed = install(root, &["--url", "https://panel.invalid"])?;
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert!(String::from_utf8_lossy(&installed.stdout).contains("Personal device joined"));
    let update = install(root, &["--url", "https://panel.invalid"])?;
    assert!(update.status.success(), "{}", String::from_utf8_lossy(&update.stderr));
    let message = String::from_utf8_lossy(&update.stdout);
    assert!(message.contains("personal device is joined as before"));
    assert!(message.contains("sudo abyss functions"));
    assert!(!message.contains("blocked locally"));
    assert_eq!(
        fs::read_to_string(root.join("units/abyssd-guard.service"))?,
        "Abyss unit --guard\n"
    );
    assert!(fs::read_to_string(root.join("units/abyssd.service"))?.contains("Wants=abyssd-guard.service"));
    Ok(())
}

#[test]
fn uninstalling_never_leaves_a_block_without_the_way_to_lift_it() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fixture(root)?;
    let guard = root.join("units/abyssd-guard.service");
    let installed = install(root, &["--url", "https://panel.invalid", "--device"])?;
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    assert_eq!(fs::read_to_string(&guard)?, "Abyss unit --guard\n");
    fs::write(root.join("state/exit.json"), "{}")?;
    fs::write(root.join("deny"), "")?;
    let refused = install(root, &["--uninstall", "--purge"])?;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("exit recover"));
    assert!(root.join("bin/abyssd").exists() && guard.exists() && root.join("state/exit.json").exists());
    fs::remove_file(root.join("deny"))?;
    assert!(install(root, &["--uninstall"])?.status.success());
    assert!(!root.join("bin/abyssd").exists() && !guard.exists() && !root.join("state/exit.json").exists());
    Ok(())
}

#[test]
fn managed_updates_need_confirmation_and_keep_the_existing_agent() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fixture(root)?;
    let args = ["--url", "https://panel.invalid", "--enable-updates"];
    let timer = root.join("units/abyssd-updates.timer");
    assert!(!install(root, &args)?.status.success());
    assert!(install(root, &["--url", "https://panel.invalid"])?.status.success());
    assert!(!timer.exists());
    fs::remove_dir_all(root.join("agent"))?;
    let agent = fs::read(root.join("bin/abyssd"))?;
    let identity = fs::read(root.join("state/credentials.json"))?;
    fs::write(root.join("manual"), "")?;
    assert!(!install(root, &args)?.status.success());
    assert!(!timer.exists());
    fs::remove_file(root.join("manual"))?;
    let enabled = install(root, &args)?;
    assert!(enabled.status.success(), "{}", String::from_utf8_lossy(&enabled.stderr));
    assert!(timer.exists());
    assert_eq!(fs::read(root.join("bin/abyssd"))?, agent);
    assert_eq!(fs::read(root.join("state/credentials.json"))?, identity);
    let helper = fs::read_to_string(root.join("units/abyssd-updates.service"))?;
    assert!(helper.contains(" -I "));
    // It replaces the binary and the unit, and nothing else.
    let writes = format!(
        "ReadWritePaths={} {}\n",
        root.join("bin").display(),
        root.join("units").display()
    );
    assert!(helper.contains(&writes), "{helper}");
    assert!(install(root, &["--uninstall"])?.status.success());
    assert!(!timer.exists());
    assert!(!root.join("updates.json").exists());
    assert!(!root.join("bin/abyssd-updates.py").exists());
    Ok(())
}

#[test]
fn cloud_boot_verifies_the_updater_separately_and_never_rejoins_on_its_failure() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fixture(root)?;
    let args = ["--url", "https://panel.invalid", "abyss-mj1.test", "--managed"];
    let timer = root.join("units/abyssd-updates.timer");
    assert!(!install(root, &["--managed", "--device"])?.status.success());
    let helper = root.join("managed-updates.py");
    let original = fs::read(&helper)?;
    fs::write(&helper, "bad checksum")?;
    let first = install(root, &args)?;
    assert!(first.status.success());
    assert!(String::from_utf8_lossy(&first.stderr).contains("checksum"));
    assert!(root.join("bin/abyssd").exists());
    assert!(!timer.exists());
    fs::write(helper, &original)?;
    assert!(install(root, &args)?.status.success());
    assert!(timer.exists());
    assert_eq!(fs::read(root.join("bin/abyssd-updates.py"))?, original);
    Ok(())
}

#[test]
fn managed_updates_verify_the_release_and_identity_offline() -> io::Result<()> {
    let output = Command::new("python3")
        .args(["-I", "-B", "tests/managed_updates.py"])
        .output()?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Ok(())
}
