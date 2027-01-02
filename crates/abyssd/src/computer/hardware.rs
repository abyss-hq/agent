//! What kind of device this is, for the panel to draw and to name. Read once
//! per connection. Never a serial number, an account or an address.
use abyss_protocol::DeviceReportHost;
use std::env::consts;
use sysinfo::System;

// Limit of the texts of DeviceReportHost in protocol/v1/device.schema.json.
const MAX_TEXT: usize = 64;

/// What the system knows of the machine under it.
#[derive(Default)]
pub struct Machine {
    /// The type of the enclosure in SMBIOS.
    pub chassis: u8,
    pub vendor: String,
    pub product: String,
    /// Lenovo writes the name of the model here, and a code into `product`.
    pub version: String,
    /// The processor says that something else runs it.
    pub hypervisor: bool,
}

/// What a board has in SMBIOS when nobody filled it in.
const BLANK: [&str; 8] = [
    "to be filled by o.e.m.",
    "default string",
    "system product name",
    "system manufacturer",
    "system version",
    "not specified",
    "none",
    "unknown",
];
/// Machines that no processor flag gives away, as on arm64.
const VIRTUAL: [&str; 7] = [
    "qemu",
    "vmware",
    "virtualbox",
    "virtual machine",
    "kvm",
    "parallels",
    "openstack",
];

fn text(value: &str) -> String {
    let value = value.trim();
    if BLANK.contains(&value.to_lowercase().as_str()) || value.contains(char::is_control) {
        return String::new();
    }
    value.chars().take(MAX_TEXT).collect::<String>().trim_end().to_owned()
}

impl Machine {
    fn is_virtual(&self) -> bool {
        let names = format!("{} {}", self.vendor, self.product).to_lowercase();
        self.hypervisor || VIRTUAL.iter().any(|name| names.contains(name))
    }

    pub fn kind(&self) -> &'static str {
        if self.is_virtual() {
            return "virtual";
        }
        // System enclosure types of the SMBIOS specification, 7.4.1.
        match self.chassis {
            3..=7 | 13 | 15 | 16 | 24 | 35 | 36 => "desktop",
            8..=10 | 14 | 31 | 32 => "laptop",
            11 => "phone",
            30 => "tablet",
            17 | 23 | 25 | 28 | 29 => "server",
            _ => "",
        }
    }

    pub fn model(&self) -> String {
        // The board of a virtual machine is made up. Who runs it is not.
        if self.is_virtual() {
            return text(&self.vendor);
        }
        let version = text(&self.version);
        if self.vendor.eq_ignore_ascii_case("lenovo") && !version.is_empty() {
            return version;
        }
        text(&self.product)
    }
}

/// An Android device says what it is for in `ro.build.characteristics`, a
/// list such as `nosdcard` or `tablet,nosdcard`.
pub fn android_kind(characteristics: &str) -> &'static str {
    let has = |name| characteristics.split(',').any(|one| one.trim() == name);
    if has("tv") {
        "tv"
    } else if has("tablet") {
        "tablet"
    } else {
        "phone"
    }
}

/// `SM-S921B` says little without its maker, and `Pixel 9` needs none.
pub fn android_model(maker: &str, model: &str) -> String {
    let (maker, model) = (text(maker), text(model));
    let known = model.to_lowercase().starts_with(&maker.to_lowercase());
    if maker.is_empty() || model.is_empty() || known || maker.eq_ignore_ascii_case("google") {
        return model;
    }
    let mut letters = maker.chars();
    let maker: String = letters
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(letters)
        .collect();
    text(&format!("{maker} {model}"))
}

/// The kind and the model from `system_profiler -json SPHardwareDataType`. The
/// answer has the serial number too, which goes no further than here.
pub fn mac(profile: &[u8]) -> (&'static str, String) {
    let profile: serde_json::Value = serde_json::from_slice(profile).unwrap_or_default();
    let hardware = &profile["SPHardwareDataType"][0];
    let said = |key: &str| text(hardware[key].as_str().unwrap_or_default());
    let (name, id) = (said("machine_name"), said("machine_model"));
    let kind = if id.starts_with("VirtualMac") || name.contains("Virtual") {
        "virtual"
    } else if name.starts_with("MacBook") || id.starts_with("MacBook") {
        "laptop"
    } else if name.is_empty() {
        ""
    } else {
        "desktop"
    };
    (kind, name)
}

#[cfg(target_os = "linux")]
fn machine() -> (&'static str, String) {
    let read = |name: &str| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).unwrap_or_default();
    let cpus = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let flags = cpus.lines().find(|line| line.starts_with("flags"));
    let machine = Machine {
        chassis: read("chassis_type").trim().parse().unwrap_or_default(),
        vendor: read("sys_vendor").trim().to_owned(),
        // A board without SMBIOS has its name in the device tree.
        product: sysinfo::Product::name().unwrap_or_default(),
        version: read("product_version"),
        hypervisor: flags.is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "hypervisor")),
    };
    (machine.kind(), machine.model())
}

#[cfg(target_os = "android")]
fn machine() -> (&'static str, String) {
    let properties = android_system_properties::AndroidSystemProperties::new();
    let get = |name| properties.get(name).unwrap_or_default();
    (
        android_kind(&get("ro.build.characteristics")),
        android_model(&get("ro.product.manufacturer"), &get("ro.product.model")),
    )
}

#[cfg(target_os = "macos")]
fn machine() -> (&'static str, String) {
    let profile = std::process::Command::new("/usr/sbin/system_profiler")
        .args(["-json", "-detailLevel", "mini", "SPHardwareDataType"])
        .output();
    profile.map_or(("", String::new()), |answer| mac(&answer.stdout))
}

#[cfg(windows)]
fn machine() -> (&'static str, String) {
    let machine = Machine {
        vendor: sysinfo::Product::vendor_name().unwrap_or_default(),
        product: sysinfo::Product::name().unwrap_or_default(),
        version: sysinfo::Product::version().unwrap_or_default(),
        ..Default::default()
    };
    let kind = match machine.kind() {
        "" => abyss_win::form(),
        kind => kind,
    };
    (kind, machine.model())
}

fn system() -> String {
    let name = match consts::OS {
        "android" => "Android".to_owned(),
        "macos" => "macOS".to_owned(),
        "windows" => "Windows".to_owned(),
        _ => text(&System::name().unwrap_or_default()),
    };
    if name.is_empty() { consts::OS.to_owned() } else { name }
}

pub(super) fn read() -> DeviceReportHost {
    let (kind, model) = machine();
    DeviceReportHost {
        kind: kind.into(),
        os: system(),
        os_version: text(&System::os_version().unwrap_or_default()),
        model,
        arch: match consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        }
        .into(),
    }
}
