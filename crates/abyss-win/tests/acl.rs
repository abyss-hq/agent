#![cfg(windows)]
use abyss_win::acl::{create_private_dir, is_private};
use std::{fs, io, path::Path, process::Command};

fn icacls(path: &Path, args: &[&str]) {
    let done = Command::new("icacls").arg(path).args(args).output().unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stdout));
}

#[test]
fn a_directory_and_what_is_in_it_stay_private() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    // Everything that this directory gives out must not reach the new one.
    icacls(temp.path(), &["/grant", "*S-1-1-0:(OI)(CI)R"]);
    let path = temp.path().join("new/private");
    create_private_dir(&path)?;
    assert!(is_private(&path)?);
    assert!(!is_private(path.parent().unwrap())?);
    fs::write(path.join("file"), "secret")?;
    fs::create_dir(path.join("inner"))?;
    assert!(is_private(&path.join("file"))? && is_private(&path.join("inner"))?);
    Ok(())
}

#[test]
fn what_exists_is_never_changed() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    icacls(temp.path(), &["/grant", "*S-1-5-32-545:R"]);
    create_private_dir(temp.path())?;
    assert!(!is_private(temp.path())?);
    Ok(())
}

/// An owner can give out access at any time, also without having any.
#[test]
fn a_foreign_owner_is_not_private() -> io::Result<()> {
    if !abyss_win::acl::elevated() {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("private");
    create_private_dir(&path)?;
    icacls(&path, &["/setowner", "*S-1-5-32-545"]);
    assert!(!is_private(&path)?);
    Ok(())
}
