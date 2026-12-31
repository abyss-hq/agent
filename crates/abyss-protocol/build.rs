//! Build the Rust wire types from the same definitions used by the panel.
//! The object alternatives of a union share a struct. Validation of the
//! selected alternative is left to the complete JSON Schema before decoding.
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write,
    fs,
    path::PathBuf,
};

type Definitions = BTreeMap<String, Value>;

fn main() {
    let mut defs = Definitions::new();
    for schema in ["common", "config", "report", "enroll", "device", "map", "links"] {
        let file = format!("../../protocol/v1/{schema}.schema.json");
        println!("cargo:rerun-if-changed={file}");
        let root: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        for (name, entry) in root["$defs"].as_object().unwrap() {
            assert!(defs.insert(name.clone(), entry.clone()).is_none());
        }
    }
    let mut out = String::new();
    for (name, def) in &defs {
        if def["type"] == "object" || is_union(def) {
            emit(&mut out, &defs, name, def);
        }
    }
    let target = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("types.rs");
    fs::write(target, out).unwrap();
}

fn is_union(def: &Value) -> bool {
    def["x-go-name"].is_string() && (def["oneOf"].is_array() || def["anyOf"].is_array())
}

fn reference(def: &Value) -> Option<&str> {
    def["$ref"].as_str()?.rsplit('/').next()
}

fn rust_name<'a>(name: &'a str, def: &'a Value) -> &'a str {
    def["x-go-name"].as_str().unwrap_or(name)
}

fn ty(defs: &Definitions, def: &Value) -> String {
    if let Some(name) = reference(def) {
        if name == "Port" {
            return "u16".into();
        }
        let target = &defs[name];
        if target["type"] == "object" || is_union(target) {
            return rust_name(name, target).into();
        }
        return ty(defs, target);
    }
    match def["type"].as_str() {
        Some("array") => format!("Vec<{}>", ty(defs, &def["items"])),
        Some("integer") => "u64".into(),
        Some("boolean") => "bool".into(),
        Some("string") => "String".into(),
        _ if def["const"].is_string() => "String".into(),
        _ if def["const"].is_boolean() => "bool".into(),
        _ if def["const"] == 1 => "u8".into(),
        _ if def["anyOf"][1]["type"] == "null" => format!("Option<{}>", ty(defs, &def["anyOf"][0])),
        _ => panic!("unsupported field definition {def}"),
    }
}

fn emit(out: &mut String, defs: &Definitions, name: &str, def: &Value) {
    let name = rust_name(name, def);
    let alternatives: Vec<_> = if is_union(def) {
        def["oneOf"]
            .as_array()
            .or_else(|| def["anyOf"].as_array())
            .unwrap()
            .iter()
            .map(|d| &defs[reference(d).unwrap()])
            .collect()
    } else {
        vec![def]
    };
    let mut fields = BTreeMap::new();
    for obj in &alternatives {
        for (field, prop) in obj["properties"].as_object().unwrap() {
            let ty = ty(defs, prop);
            if let Some(prev) = fields.insert(field, ty.clone()) {
                assert_eq!(prev, ty, "incompatible {name}.{field}");
            }
        }
    }
    let required: BTreeSet<_> = fields
        .keys()
        .copied()
        .filter(|k| {
            alternatives.iter().all(|a| {
                a["required"]
                    .as_array()
                    .is_some_and(|v| v.iter().any(|x| x == k.as_str()))
            })
        })
        .collect();

    let derive = match name {
        "SiteRule" => "",
        "Traffic" => ", serde::Serialize, Copy, Debug",
        _ => ", serde::Serialize",
    };
    writeln!(
        out,
        "#[derive(Clone, Default, PartialEq, Eq, serde::Deserialize{derive})]\npub struct {name} {{"
    )
    .unwrap();
    for (key, mut t) in fields {
        let field = match key.as_str() {
            "type" => "kind",
            "self" => "this",
            s => s,
        };
        if field != key {
            writeln!(out, "#[serde(rename = {key:?})]").unwrap();
        }
        match (name, field) {
            ("DeviceMapAWG", _) if t == "u64" => t = "usize".into(),
            ("DeviceMapRelay", "path") => t = "u8".into(),
            // A forwarder with no active destination still sends forward:null.
            ("SnapshotNode", "forward") => {
                writeln!(out, r#"#[serde(with = "serde_with::rust::double_option")]"#).unwrap();
                t = format!("Option<{t}>");
            }
            ("LinkAnswer", "status") => t = "u16".into(),
            ("SiteRule", "devices") | ("Report", "inbounds" | "roles") => t = format!("Option<{t}>"),
            _ => {}
        };
        if !required.contains(key) {
            let skip = match t.as_str() {
                "String" => "String::is_empty",
                "u64" => "is_zero",
                "bool" => "is_false",
                s if s.starts_with("Option<") => "Option::is_none",
                s if s.starts_with("Vec<") => "Vec::is_empty",
                _ => {
                    t = format!("Option<{t}>");
                    "Option::is_none"
                }
            };
            writeln!(out, "#[serde(default, skip_serializing_if = {skip:?})]").unwrap();
        }
        writeln!(out, "pub {field}: {t},").unwrap();
    }
    writeln!(out, "}}").unwrap();
    if name == "Traffic" {
        return;
    }
    // Documents can contain bearer tokens and device credentials at arbitrary depth.
    writeln!(
        out,
        "impl std::fmt::Debug for {name} {{ \
         fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{ \
         f.write_str(\"{name} {{ .. }}\") }} }}"
    )
    .unwrap();
}
