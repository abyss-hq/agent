#[path = "../src/upgrade/release.rs"]
mod release;

use release::{Version, asset_redirect, checksum, version_from_location};
use std::str::FromStr;

#[test]
fn stable_versions_are_canonical_and_compared_numerically() {
    for version in ["0.0.0", "1.0.11", "999999999.123.4"] {
        assert_eq!(Version::from_str(version).unwrap().to_string(), version);
    }
    assert!(Version::from_str("0.10.0").unwrap() > Version::from_str("0.9.999").unwrap());
    for invalid in [
        "",
        "1.2",
        "1..0",
        "1.2.3.4",
        "01.2.3",
        "+2.3.1",
        "v1.2.3",
        "1.2.3\n",
        "1.2.3-rc",
        "1.2.3+build",
        "1000000000.0.1",
        "1.２.3",
        "1.2.3/path",
    ] {
        assert!(Version::from_str(invalid).is_err());
    }
}

#[test]
fn only_a_release_tag_from_the_expected_repository_can_select_a_version() {
    let location = "https://github.com/abyss-hq/agent/releases/tag/v0.5.0";
    assert_eq!(version_from_location(location).unwrap().to_string(), "0.5.0");
    for url in [
        location.replace("https", "http"),
        location.replace("agent/", "another/"),
        location.replace("/v0", "/0"),
        format!("{location}?secret"),
        format!("{location}/../v1.2.3"),
    ] {
        assert!(!version_from_location(&url).unwrap_err().to_string().contains("secret"));
    }
}

#[test]
fn release_assets_stay_on_github_over_https() {
    for host in ["release-assets.githubusercontent.com", "objects.githubusercontent.com"] {
        let url = format!("https://{host}/asset?signature=secret");
        assert!(asset_redirect(&url).is_ok());
        for denied in [
            url.replace("https", "http"),
            url.replace(host, &format!("{host}.example")),
            url.replace(host, "github.com"),
            url.replace(host, &format!("{host}:8443")),
            url.replace(host, &format!("other@{host}")),
            url + "#fragment",
        ] {
            assert!(!asset_redirect(&denied).unwrap_err().to_string().contains("secret"));
        }
    }
}

#[test]
fn the_platform_must_have_one_exact_checksum_entry() {
    let file = "abyssd-darwin-arm64";
    let hash = "0123456789abcdef".repeat(4);
    let line = format!("{hash}  {file}\n");
    let other = format!("{} *{file}-extra\n", "a".repeat(64));
    assert_eq!(checksum(format!("{other}{line}").as_bytes(), file).unwrap(), hash);
    assert_eq!(checksum(format!("{hash} *{file}").as_bytes(), file).unwrap(), hash);
    for invalid in [
        other,
        format!("{line}{line}"),
        format!("{line}{}  {file}", "a".repeat(64)),
        format!("z{hash}  {file}"),
        format!("{}  {file}", "x".repeat(64)),
        format!("{hash}  ../{file}"),
        format!("{hash} {file}"),
        format!("{hash}  {file} "),
    ] {
        assert!(checksum(invalid.as_bytes(), file).is_err());
    }
}

#[tokio::test]
#[ignore = "downloads a public release from GitHub into an anonymous temporary file"]
async fn verify_latest_release_without_installing_it() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let version = release::latest().await?;
    let mut file = tempfile::tempfile()?;
    release::download(version, &mut file).await?;
    assert!(file.metadata()?.len() > 0);
    Ok(())
}
