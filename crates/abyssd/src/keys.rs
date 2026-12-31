//! Keys that outlive a restart. A corrupted one must stop the listener that
//! needs it. Silent regeneration would strand existing apps.
use abyss_core::StateDir;
use abyss_proxy::{decode_key, new_key};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Key {
    node_id: Uuid,
    private_key: String,
}

pub fn get(state: &StateDir, file: &str, node: &str) -> Result<[u8; 32]> {
    let node_id = node.parse()?;
    if let Some(body) = state.read(file)? {
        let doc: Key = serde_json::from_slice(&body).ok().context("invalid key file")?;
        let key = decode_key(&doc.private_key)?;
        ensure!(key != [0; 32], "invalid key");
        if doc.node_id == node_id {
            return Ok(key);
        }
    }
    let key = new_key();
    state.write(
        file,
        &serde_json::to_vec(&Key {
            node_id,
            private_key: URL_SAFE_NO_PAD.encode(key),
        })?,
    )?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct Certificate {
    node_id: Uuid,
    certificate: String,
    private_key: String,
}

pub fn certificate(
    state: &StateDir,
    node: &str,
    create: impl FnOnce() -> Result<(Vec<u8>, Vec<u8>)>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let node_id = node.parse()?;
    if let Some(body) = state.read("certificate.json")? {
        let doc: Certificate = serde_json::from_slice(&body).ok().context("invalid certificate file")?;
        if doc.node_id == node_id {
            let decode = |label: &str, s: &str| -> Result<Vec<u8>> {
                Ok(pem::encode(&pem::Pem::new(label, STANDARD.decode(s)?)).into_bytes())
            };
            return Ok((
                decode("CERTIFICATE", &doc.certificate)?,
                decode("PRIVATE KEY", &doc.private_key)?,
            ));
        }
    }
    let (cert, key) = create()?;
    let record = Certificate {
        node_id,
        certificate: STANDARD.encode(pem::parse(&cert)?.contents()),
        private_key: STANDARD.encode(pem::parse(&key)?.contents()),
    };
    state.write("certificate.json", &serde_json::to_vec(&record)?)?;
    Ok((cert, key))
}
