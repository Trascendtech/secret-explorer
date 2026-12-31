//! Local encrypted store.
//!
//! Holds settings, connector configurations and the user's local organization
//! (folders, favorites, tags, aliases). It never holds secret values.
//!
//! On disk: `MAGIC (6 bytes) | nonce (24 bytes) | XChaCha20-Poly1305 ciphertext`.
//! The 256-bit key is random and lives in the OS keychain (macOS Keychain,
//! Windows Credential Manager, Linux Secret Service), never next to the file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::connectors::ConnectorConfig;
use crate::error::{AppError, Result};

const MAGIC: &[u8; 6] = b"TTSE\x00\x01";
const NONCE_LEN: usize = 24;
pub const KEYRING_SERVICE: &str = "com.trascendtech.secret-explorer";
const KEYRING_USER: &str = "store-key-v1";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Explicit path to the `sops` binary. Empty = auto-detect.
    pub sops_binary: String,
    /// Seconds before a copied secret is wiped from the clipboard.
    pub clipboard_clear_secs: u64,
    /// Seconds a revealed value stays visible.
    pub reveal_hide_secs: u64,
    /// Minutes of inactivity before the UI locks.
    pub auto_lock_minutes: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sops_binary: String::new(),
            clipboard_clear_secs: 30,
            reveal_hide_secs: 20,
            auto_lock_minutes: 5,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Folder {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    /// Secret ids (see `SecretEntry::id`). References, not copies.
    pub items: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Organization {
    pub folders: Vec<Folder>,
    pub favorites: BTreeSet<String>,
    pub tags: BTreeMap<String, BTreeSet<String>>,
    pub aliases: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct StoreData {
    pub version: u32,
    pub settings: Settings,
    pub connectors: Vec<ConnectorConfig>,
    pub organization: Organization,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            version: 1,
            settings: Settings::default(),
            connectors: Vec::new(),
            organization: Organization::default(),
        }
    }
}

pub struct EncryptedStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    pub data: StoreData,
}

impl EncryptedStore {
    /// Opens (or creates) the store, taking the key from the OS keychain.
    pub fn open(path: PathBuf) -> Result<Self> {
        let key = load_or_create_key(path.exists())?;
        Self::open_with_key(path, key)
    }

    pub fn open_with_key(path: PathBuf, key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let data = if path.exists() {
            decrypt(&key, &fs::read(&path)?)?
        } else {
            StoreData::default()
        };
        let store = Self { path, key, data };
        if !store.path.exists() {
            store.save()?;
        }
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let blob = encrypt(&self.key, &plain)?;
        write_atomic(&self.path, &blob)
    }
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

fn encrypt(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = cipher(key)
        .encrypt(
            &nonce,
            Payload {
                msg: plain,
                aad: MAGIC,
            },
        )
        .map_err(|_| AppError::msg("Could not encrypt the local store"))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt(key: &[u8; 32], blob: &[u8]) -> Result<StoreData> {
    if blob.len() < MAGIC.len() + NONCE_LEN || &blob[..MAGIC.len()] != MAGIC {
        return Err(AppError::msg("The local store has an unknown format"));
    }
    let nonce = XNonce::from_slice(&blob[MAGIC.len()..MAGIC.len() + NONCE_LEN]);
    let ct = &blob[MAGIC.len() + NONCE_LEN..];
    let plain = Zeroizing::new(
        cipher(key)
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: MAGIC,
                },
            )
            .map_err(|_| {
                AppError::msg("Could not decrypt the local store (wrong key or tampered file)")
            })?,
    );
    Ok(serde_json::from_slice(&plain)?)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn load_or_create_key(store_exists: bool) -> Result<Zeroizing<[u8; 32]>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)?;
    match entry.get_password() {
        Ok(b64) => {
            let raw = Zeroizing::new(
                B64.decode(b64.trim())
                    .map_err(|_| AppError::msg("The store key in the keychain is corrupt"))?,
            );
            let mut key = Zeroizing::new([0u8; 32]);
            if raw.len() != 32 {
                return Err(AppError::msg(
                    "The store key in the keychain has the wrong size",
                ));
            }
            key.copy_from_slice(&raw);
            Ok(key)
        }
        Err(keyring::Error::NoEntry) if !store_exists => {
            let generated = XChaCha20Poly1305::generate_key(&mut OsRng);
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&generated);
            let encoded = Zeroizing::new(B64.encode(&key[..]));
            entry.set_password(&encoded)?;
            Ok(key)
        }
        Err(keyring::Error::NoEntry) => Err(AppError::msg(
            "The local store exists but its key is missing from the system keychain. \
             Restore the keychain entry or delete the store file to start over.",
        )),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Zeroizing<[u8; 32]> {
        Zeroizing::new([7u8; 32])
    }

    #[test]
    fn roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.ttse");
        let mut s = EncryptedStore::open_with_key(path.clone(), key()).unwrap();
        s.data.organization.favorites.insert("abc".into());
        s.save().unwrap();

        let raw = fs::read(&path).unwrap();
        assert!(
            !String::from_utf8_lossy(&raw).contains("abc"),
            "store must not be plaintext"
        );

        let s2 = EncryptedStore::open_with_key(path.clone(), key()).unwrap();
        assert!(s2.data.organization.favorites.contains("abc"));

        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(EncryptedStore::open_with_key(path.clone(), key()).is_err());

        fs::write(&path, &raw).unwrap();
        assert!(EncryptedStore::open_with_key(path, Zeroizing::new([8u8; 32])).is_err());
    }
}
