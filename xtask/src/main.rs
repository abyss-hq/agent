//! Small, reproducible entry points. No test requiring privileges or a local
//! reference program is invoked by the ordinary workspace checks.
#![forbid(unsafe_code)]

use std::{env, io, path::Path, process::Command};

fn cargo(args: &[&str]) -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let status = Command::new(env!("CARGO")).current_dir(root).args(args).status()?;
    if !status.success() {
        return Err(io::Error::other(format!("cargo {} failed ({status})", args[0])));
    }
    Ok(())
}

// Native builds work with the host toolchain. An explicit target selects
// a release build under the same Cargo target directory as this xtask.
fn package(target: Option<&str>, debug: bool) -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let exe = env::current_exe()?;
    let dir = exe
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("missing Cargo target directory"))?;
    let name = match target {
        Some(triple) => xtask::target_name(triple)?.to_owned(),
        None => xtask::native_name()?,
    };
    let profile = if debug { "dev" } else { "release" };
    let mut build = vec![
        "build",
        "--locked",
        "-p",
        "abyssd",
        "--bin",
        "abyssd",
        "--profile",
        profile,
    ];
    let out = if let Some(triple) = target {
        build.extend(["--target", triple]);
        dir.join(triple)
    } else {
        dir.to_owned()
    };
    if let Some(triple) = target.filter(|t| t.ends_with("-linux-musl")) {
        let status = Command::new("bash")
            .current_dir(root)
            .arg("xtask/linux-musl.sh")
            .arg(triple)
            .arg(dir)
            .arg(env!("CARGO"))
            .args(build)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("Linux build failed ({status})")));
        }
    } else {
        cargo(&build)?;
    }
    let binary = out
        .join(if debug { "debug" } else { "release" })
        .join(if name.ends_with(".exe") { "abyssd.exe" } else { "abyssd" });
    xtask::package(&binary, &root.join("dist/agent"), &name)?;
    println!("dist/agent/{name}\ndist/agent/SHA256SUMS");
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["package"] => package(None, false),
        ["package", "--debug"] => package(None, true),
        ["package", "--target", target] => package(Some(target), false),
        ["wintun", file] => {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
            xtask::wintun(Path::new(file), &root.join("dist/agent"))?;
            println!("dist/agent/{}\ndist/agent/SHA256SUMS", xtask::WINTUN);
            Ok(())
        }
        ["check"] => {
            cargo(&["fmt", "--all", "--", "--check"])?;
            cargo(&[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ])?;
            cargo(&["test", "--workspace", "--locked"])?;
            cargo(&["build", "--locked", "-p", "abyssd"])
        }
        ["interop"] => {
            if env::var_os("ABYSS_STOCK_XRAY")
                .is_none_or(|file| !Path::new(&file).is_absolute() || !Path::new(&file).is_file())
            {
                return Err(io::Error::other(
                    "set ABYSS_STOCK_XRAY to the absolute path of a stock Xray executable",
                ));
            }
            cargo(&[
                "test",
                "--locked",
                "-p",
                "abyss-proxy",
                "--test",
                "xray",
                "--",
                "--ignored",
                "--nocapture",
            ])
        }
        [] | ["--help" | "-h"] => {
            println!(
                "cargo xtask check     Format check, Clippy, tests and daemon build\n\
                 cargo xtask interop   Run stock Xray and optional sing-box loopback tests\n\
                 cargo xtask package [--debug]   Build for the current host in dist/agent\n\
                 cargo xtask package --target TRIPLE   Build for Linux musl, macOS or Windows\n\
                 cargo xtask wintun FILE   Add wintun.dll to dist/agent for computers with Windows"
            );
            Ok(())
        }
        _ => Err(io::Error::other(
            "usage: cargo xtask check|interop|package [--debug | --target TRIPLE]|wintun FILE",
        )),
    }
}
