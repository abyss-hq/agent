//! A file in /etc/resolver names the server for one domain and everything
//! below it. macOS notices a new one by itself, see resolver(5).
use super::Link;
use crate::names::SERVER;
use anyhow::{Context, Result};
use std::{fs, io::ErrorKind, path::Path};

const DIR: &str = "/etc/resolver";
/// A file without this line belongs to somebody else.
const MARK: &str = "# Written by the Abyss agent, which removes it again.";
/// Not a domain that anybody asks for. The search list in any of the files
/// counts for all names of one label.
const SEARCH: &str = "search.abyss";

fn ours(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.starts_with(MARK))
}

fn write(name: &str, line: &str) -> Result<()> {
    let path = Path::new(DIR).join(name);
    let text = format!("{MARK}\n{line}\n");
    match fs::read_to_string(&path) {
        Ok(current) if current == text => return Ok(()),
        Ok(current) => anyhow::ensure!(
            current.starts_with(MARK),
            "Another program has set the servers for {name}"
        ),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("Cannot read /etc/resolver"),
    }
    // The agent runs with a umask that hides its files from others, and the
    // resolver of every program reads these.
    use std::os::unix::fs::PermissionsExt;
    if !Path::new(DIR).is_dir() {
        fs::create_dir_all(DIR).context("Cannot create /etc/resolver")?;
        fs::set_permissions(DIR, fs::Permissions::from_mode(0o755))?;
    }
    fs::write(&path, text).context("Cannot write to /etc/resolver")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

fn clear(keep: &[&str]) -> Result<()> {
    let entries = match fs::read_dir(DIR) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        entries => entries.context("Cannot read /etc/resolver")?,
    };
    for entry in entries {
        let path = entry?.path();
        let kept = path
            .file_name()
            .is_some_and(|name| keep.iter().any(|keep| name == *keep));
        if !kept && ours(&path) {
            fs::remove_file(path).context("Cannot remove the old names from /etc/resolver")?;
        }
    }
    Ok(())
}

pub(super) async fn apply(link: &Link) -> Result<()> {
    let suffix = &link.suffix;
    clear(&[suffix, SEARCH])?;
    write(suffix, &format!("nameserver {SERVER}"))?;
    write(SEARCH, &format!("search {suffix}"))
}

pub(super) async fn remove() -> Result<()> {
    clear(&[])
}
