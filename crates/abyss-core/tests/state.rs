use abyss_core::StateDir;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};

/// Windows has two kinds, both only for administrators.
#[cfg(windows)]
fn symlink(target: impl AsRef<std::path::Path>, link: impl AsRef<std::path::Path>) -> std::io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    if target.as_ref().is_dir() {
        symlink_dir(target, link)
    } else {
        symlink_file(target, link)
    }
}

#[test]
fn concurrent_join_reuses_the_same_persisted_installation() {
    let parent = tempfile::tempdir().unwrap();
    let dir = StateDir::open(parent.path().join("state")).unwrap();
    std::thread::scope(|scope| {
        let tasks = (0..8)
            .map(|_| scope.spawn(|| dir.install_id().unwrap()))
            .collect::<Vec<_>>();
        let expected = dir.install_id().unwrap();
        for task in tasks {
            assert_eq!(expected, task.join().unwrap());
        }
    });
    dir.write("install_id", b"bad").unwrap();
    assert!(dir.install_id().is_err());
    assert_eq!(dir.read("install_id").unwrap().unwrap(), b"bad");
    dir.remove("install_id").unwrap();
    dir.remove("install_id").unwrap();
    assert!(dir.read("install_id").unwrap().is_none());
}

#[test]
fn accepts_single_file_names_only() {
    let parent = tempfile::tempdir().unwrap();
    let dir = StateDir::open(parent.path().join("state")).unwrap();
    for name in ["", ".", "..", "../file", "dir/file", "./file", "file/"] {
        assert!(dir.read(name).is_err());
        assert!(dir.write(name, b"bad").is_err());
        assert!(dir.remove(name).is_err());
    }
}

#[test]
fn oversized_state_cannot_replace_the_last_good_file() {
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("state");
    let dir = StateDir::open(&path).unwrap();
    dir.write("map", b"saved").unwrap();
    let size = (64 << 20) + 1;
    assert!(dir.write("map", &vec![0; size]).is_err());
    assert_eq!(dir.read("map").unwrap().unwrap(), b"saved");
    std::fs::File::options()
        .write(true)
        .open(path.join("map"))
        .unwrap()
        .set_len(size as u64)
        .unwrap();
    assert!(dir.read("map").is_err());
}

#[cfg(unix)]
#[test]
fn root_join_preserves_service_ownership() {
    let parent = tempfile::tempdir().unwrap();
    if parent.path().metadata().unwrap().uid() != 0 {
        return;
    }
    let path = parent.path().join("state");
    let dir = StateDir::open(&path).unwrap();
    chown(&path, Some(65534), Some(65533)).unwrap();
    for data in [b"first", b"again"] {
        dir.write("secret", data).unwrap();
        let meta = path.join("secret").metadata().unwrap();
        assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o777), (65534, 65533, 0o600));
        assert_eq!(dir.read("secret").unwrap().unwrap(), data);
    }
}

#[cfg(unix)]
#[test]
fn no_links_or_public_files() {
    let parent = tempfile::tempdir().unwrap();
    let path = parent.path().join("state");
    let dir = StateDir::open(&path).unwrap();
    dir.write("secret", b"contents").unwrap();
    let file = path.join("secret");
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    symlink(&file, path.join("link")).unwrap();
    assert!(dir.read("link").is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(dir.read("secret").unwrap().unwrap(), b"contents");
    for mode in [0o644, 0o700] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        assert!(dir.read("secret").is_err());
    }
    dir.write("secret", b"updated").unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    fs::create_dir(path.join("nested")).unwrap();
    assert!(dir.read("nested").is_err());
    let alias = parent.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(StateDir::open(alias).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(StateDir::open(&path).is_err());
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o755);
}

#[cfg(windows)]
#[test]
fn no_links_or_shared_directories() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let dir = StateDir::open(&path)?;
    dir.write("secret", b"contents")?;
    symlink(path.join("secret"), path.join("link"))?;
    assert!(dir.read("link").is_err());
    fs::create_dir(path.join("nested"))?;
    assert!(dir.read("nested").is_err());
    let alias = temp.path().join("alias");
    symlink(&path, &alias)?;
    assert!(StateDir::open(alias).is_err());
    let everyone = std::process::Command::new("icacls")
        .arg(&path)
        .args(["/grant", "*S-1-1-0:R"])
        .output()?;
    assert!(everyone.status.success());
    assert!(StateDir::open(&path).is_err());
    Ok(())
}

/// The file that stands for the lock of a directory is not state.
#[test]
fn a_lock_waits_for_the_one_before_and_leaves_nothing_to_list() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = StateDir::open(temp.path().join("state"))?;
    let held = dir.lock()?;
    std::thread::scope(|scope| {
        let (done, wait) = std::sync::mpsc::channel();
        let dir = &dir;
        scope.spawn(move || done.send(dir.lock().is_ok()));
        let soon = std::time::Duration::from_millis(100);
        assert!(wait.recv_timeout(soon).is_err());
        drop(held);
        assert_eq!(wait.recv_timeout(soon * 50), Ok(true));
    });
    assert!(dir.files()?.is_empty());
    Ok(())
}

#[test]
fn writes_replace_the_entry_and_leave_nothing_behind() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let dir = StateDir::open(&path)?;
    dir.write("secret", b"old")?;
    let reader = fs::File::open(path.join("secret"))?;
    dir.write("secret", b"new")?;
    assert_eq!(std::io::read_to_string(reader)?, "old");
    assert_eq!(dir.read("secret")?.unwrap(), b"new");
    let outside = temp.path().join("outside");
    fs::write(&outside, "preserve")?;
    symlink(&outside, path.join("link"))?;
    dir.write("link", b"own")?;
    assert_eq!(dir.read("link")?.unwrap(), b"own");
    assert_eq!(fs::read_to_string(outside)?, "preserve");
    fs::create_dir(path.join("nested"))?;
    assert!(dir.write("nested", b"refused").is_err());
    let mut files = dir.files()?;
    files.sort();
    assert_eq!(files, ["link", "secret"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_planted_fifo_is_refused_without_waiting() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("state");
    let dir = StateDir::open(&path)?;
    let made = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(path.join("secret"))
        .status()?;
    assert!(made.success());
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(dir.read("secret").is_err()));
    assert_eq!(wait.recv_timeout(std::time::Duration::from_secs(5)), Ok(true));
    Ok(())
}

#[test]
fn release_node_preserves_enrollment_snapshot_and_symlink_targets() -> std::io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("node");
    let state = StateDir::open(&path)?;
    let _guard = state.lock()?;
    let outside = temp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("preserve"), "ok")?;
    let lists = state.subdir("lists")?;
    lists.write("domains", b"ok")?;
    symlink(&outside, path.join("elsewhere"))?;
    symlink(&outside, path.join("lists/link"))?;
    assert_eq!(lists.files()?, vec!["domains"]);
    assert!(state.subdir("elsewhere").is_err());
    #[cfg(unix)]
    fs::remove_file(path.join("elsewhere"))?;
    #[cfg(windows)]
    fs::remove_dir(path.join("elsewhere"))?;
    assert!(state.subdir("../outside").is_err());
    let keep = [
        "install_id",
        "credentials.json",
        "snapshot.json",
        "wireguard.json",
        "acme-not-a-digest",
    ];
    for name in keep {
        state.write(name, b"keep")?;
    }
    for name in [
        "reality.key",
        "link.key",
        "certificate.json",
        &format!("acme-{}", "a".repeat(64)),
    ] {
        state.write(name, b"drop")?;
    }
    state.remove_node_data()?;
    state.remove_node_data()?;
    assert_eq!(state.files()?.len(), keep.len());
    for name in keep {
        assert_eq!(state.read(name)?.unwrap(), b"keep");
    }
    assert!(!path.join("lists").exists());
    assert_eq!(fs::read_to_string(outside.join("preserve"))?, "ok");
    Ok(())
}

#[test]
fn interrupted_writes_are_swept_only_for_the_agents_known_files() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let state = StateDir::open(&path)?;
    let interrupted = [
        "credentials.json.tmp-abcDEF123456",
        "wireguard.json.tmp-001122334455",
        "display.json.tmp-001122334455",
        "exit.json.tmp-001122334455",
        &format!("acme-{}.tmp-001122334455", "a".repeat(64)),
    ];
    for file in interrupted {
        state.write(file, b"partial")?;
    }
    let preserve = [
        "credentials.json",
        "credentials.json.tmp-backup",
        "credentials.json.tmp-tooShort",
        "credentials.json.tmp-00112233445!",
        "credentials.json.tmp-001122334455.bak",
        "borrowed.tmp-001122334455",
        "acme-manual.tmp-001122334455",
    ];
    for file in preserve {
        state.write(file, b"keep")?;
    }
    symlink(path.join("credentials.json"), path.join("map.json.tmp-001122334455"))?;
    state.cleanup_interrupted_writes()?;
    for file in interrupted {
        assert!(state.read(file)?.is_none());
    }
    assert_eq!(state.files()?.len(), preserve.len());
    for file in preserve {
        assert_eq!(state.read(file)?.unwrap(), b"keep");
    }
    assert!(state.modified("credentials.json").is_ok());
    assert!(state.modified("map.json.tmp-001122334455").is_err());
    Ok(())
}
