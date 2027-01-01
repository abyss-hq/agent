//! Fetch one stable release from the official repository. Resolve "latest"
//! once so a concurrent publication cannot mix a manifest and a binary.
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::{Client, Response, StatusCode, Url, header, redirect};
use sha2::{Digest, Sha256};
use std::{env, fmt, fs::File, io::Write, str::FromStr, time::Duration};

const RELEASES: &str = "https://github.com/abyss-hq/agent/releases";
const INVALID_VERSION: &str = "Expected a stable agent version in the form X.Y.Z";

// Same numeric ordering and component limits as deploy/managed-updates.py.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version([u32; 3]);

impl FromStr for Version {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let mut input = value.split('.');
        let mut parts = [0; 3];
        for part in &mut parts {
            let s = input.next().context(INVALID_VERSION)?;
            ensure!(
                (1..=9).contains(&s.len())
                    && (s == "0" || !s.starts_with('0'))
                    && s.bytes().all(|b| b.is_ascii_digit()),
                INVALID_VERSION
            );
            *part = s.parse().context(INVALID_VERSION)?;
        }
        ensure!(input.next().is_none(), INVALID_VERSION);
        Ok(Self(parts))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

fn client() -> Result<Client> {
    Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(redirect::Policy::none())
        .user_agent("abyssd-upgrade")
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|_| anyhow!("Cannot prepare the release download"))
}

fn location(response: &Response) -> Result<&str> {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .context("Invalid release redirect")
}

pub(super) fn version_from_location(location: &str) -> Result<Version> {
    location
        .strip_prefix(RELEASES)
        .and_then(|s| s.strip_prefix("/tag/v"))
        .context("Unrecognized GitHub release")?
        .parse()
}

pub async fn latest() -> Result<Version> {
    let response = client()?
        .get(format!("{RELEASES}/latest"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|_| anyhow!("Cannot check for agent updates on GitHub"))?;
    ensure!(
        response.status() == StatusCode::FOUND,
        "No stable agent release found on GitHub"
    );
    version_from_location(location(&response)?)
}

// Asset redirects carry temporary signed query strings. Never print them or
// propagate a reqwest error that could include the URL.
pub(super) fn asset_redirect(location: &str) -> Result<Url> {
    let url = Url::parse(location).map_err(|_| anyhow!("Invalid release asset redirect"))?;
    ensure!(
        url.scheme() == "https"
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && matches!(
                url.domain(),
                Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
            ),
        "Unexpected release asset destination"
    );
    Ok(url)
}

async fn fetch(
    client: &Client,
    version: Version,
    name: &str,
    mut limit: usize,
    output: &mut impl Write,
) -> Result<String> {
    let mut url = Url::parse(&format!("{RELEASES}/download/v{version}/{name}"))?;
    for _ in 0..3 {
        let mut response = client
            .get(url)
            .send()
            .await
            .map_err(|_| anyhow!("Cannot download the agent release"))?;
        match response.status() {
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                url = asset_redirect(location(&response)?)?;
                continue;
            }
            StatusCode::OK => {}
            _ => bail!("The requested agent release file is unavailable"),
        }
        let too_large = "Release file exceeds the size limit";
        ensure!(response.content_length().is_none_or(|n| n <= limit as u64), too_large);
        let mut hash = Sha256::new();
        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("Release download was interrupted"))?
        {
            limit = limit.checked_sub(bytes.len()).context(too_large)?;
            hash.update(&bytes);
            output.write_all(&bytes).context("Cannot write the agent release")?;
        }
        return Ok(format!("{:x}", hash.finalize()));
    }
    bail!("Too many release redirects")
}

/// Accept the text and binary markers emitted by sha256sum. Reject ambiguous
/// entries even if one of the digests matches.
pub(super) fn checksum<'a>(manifest: &'a [u8], name: &str) -> Result<&'a str> {
    let invalid = "Invalid release checksum manifest";
    let mut expected = None;
    for line in std::str::from_utf8(manifest).context(invalid)?.lines() {
        let (digest, file) = line.split_once(' ').context(invalid)?;
        let file = file.strip_prefix([' ', '*']).context(invalid)?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            invalid
        );
        if file == name {
            ensure!(expected.replace(digest).is_none(), "Duplicate release checksum");
        }
    }
    expected.context("Missing checksum for this platform")
}

pub async fn download(version: Version, file: &mut File) -> Result<()> {
    let os = match env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        _ => bail!("Agent upgrades require Linux or macOS"),
    };
    let arch = match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => bail!("Agent upgrades require amd64 or arm64"),
    };
    let name = format!("abyssd-{os}-{arch}");
    let client = client()?;
    let mut manifest = Vec::new();
    fetch(&client, version, "SHA256SUMS", 65536, &mut manifest).await?;
    let expected = checksum(&manifest, &name)?;
    let actual = fetch(&client, version, &name, 128 << 20, file).await?;
    ensure!(actual == expected, "Agent release checksum mismatch");
    Ok(())
}
