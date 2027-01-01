use sha2::{Digest, Sha256};
use std::{fs, io};
use xtask::{native_name, package, target_name, wintun};

#[test]
fn only_supported_release_targets_get_installer_names() -> io::Result<()> {
    for (arch, suffix) in [("x86_64", "amd64"), ("aarch64", "arm64")] {
        assert_eq!(
            target_name(&format!("{arch}-apple-darwin"))?,
            format!("abyssd-darwin-{suffix}")
        );
        assert_eq!(
            target_name(&format!("{arch}-unknown-linux-musl"))?,
            format!("abyssd-linux-{suffix}")
        );
    }
    assert_eq!(target_name("x86_64-pc-windows-msvc")?, "abyssd-windows-amd64.exe");
    for other in [
        "aarch64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "../aarch64-apple-darwin",
        "i686-unknown-linux-musl",
    ] {
        assert!(target_name(other).is_err());
    }
    Ok(())
}

#[test]
fn native_and_existing_platforms_share_a_reproducible_manifest() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let source = tmp.path().join("abyssd");
    let dir = tmp.path().join("agent");
    let name = native_name()?;
    fs::write(&source, "v1")?;
    package(&source, &dir, &name)?;
    let other = if name == "abyssd-darwin-arm64" {
        "abyssd-linux-amd64"
    } else {
        "abyssd-darwin-arm64"
    };
    fs::write(dir.join(other), "foreign")?;
    fs::write(dir.join("unrelated"), "ignored")?;
    fs::write(&source, "v2")?;
    package(&source, &dir, &name)?;
    let mut lines = [(name.as_str(), "v2"), (other, "foreign")];
    lines.sort_unstable();
    let expected = lines
        .into_iter()
        .map(|(platform, contents)| format!("{:x}  {platform}\n", Sha256::digest(contents.as_bytes())))
        .collect::<String>();
    assert_eq!(fs::read_to_string(dir.join("SHA256SUMS"))?, expected);
    assert_eq!(fs::read_to_string(dir.join(&name))?, "v2");
    assert!(package(&source, &dir, "../abyssd").is_err());
    assert!(wintun(&source, &dir).is_err());
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn the_installed_executable_can_run_during_repackaging() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let name = native_name()?;
    let dir = tmp.path();
    let source = std::path::Path::new("/bin/true");
    package(source, dir, &name)?;
    std::thread::scope(|threads| -> io::Result<()> {
        let writer = threads.spawn(|| {
            for _ in 0..32 {
                package(source, dir, &name)?;
            }
            Ok(())
        });
        // A shell starts it. Our own fork would briefly share the writer's
        // open file, which is not what an installer does.
        let start = "for _ in $(seq 32); do \"$0\" || exit 1; done";
        let mut shell = std::process::Command::new("sh");
        assert!(shell.args(["-c", start]).arg(dir.join(&name)).status()?.success());
        writer.join().unwrap()
    })
}

#[test]
fn installer_for_windows_can_be_personalized_by_the_panel() {
    let script = include_str!("../../deploy/install.ps1");
    for line in [
        "$panel = '__ABYSS_URL__'",
        "$source = 'https://github.com/abyss-hq/agent/releases/latest/download'",
    ] {
        assert_eq!(script.lines().filter(|l| l.trim_start() == line).count(), 1);
        let name = line.split_once(" = ").unwrap().0;
        assert_eq!(
            script
                .lines()
                .filter(|l| l.trim_start().starts_with(&format!("{name} = ")))
                .count(),
            1
        );
    }
    // Old versions of PowerShell guess the encoding of a download.
    assert!(script.is_ascii());
    assert!(script.contains(xtask::WINTUN) && script.contains("abyssd-windows-amd64.exe"));
    assert!(script.trim_end().ends_with("} @PSBoundParameters"));
}

#[test]
fn installer_can_be_personalized_by_the_panel() {
    let script = include_str!("../../deploy/install.sh");
    assert_eq!(
        script
            .lines()
            .filter(|line| line.starts_with("url='") && line.ends_with('\''))
            .count(),
        1
    );
    assert_eq!(
        script
            .lines()
            .filter(|line| line.starts_with("from='") && line.ends_with('\''))
            .count(),
        1
    );
    assert!(script.contains("url='__ABYSS_URL__'"));
    assert!(script.contains("from='https://github.com/abyss-hq/agent/releases/latest/download'"));
    assert!(script.trim_end().ends_with(r#"{ main "$@"; }"#));
}
