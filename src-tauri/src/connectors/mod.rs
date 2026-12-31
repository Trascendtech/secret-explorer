//! Connector abstraction.
//!
//! A connector exposes one secret backend (SOPS files, Vault, Azure Key Vault,
//! a cloud secret manager...) through the same two operations:
//!
//! * `scan` lists secrets as metadata only: where they live in their source
//!   hierarchy and how they are protected. It must not decrypt values.
//! * `reveal` fetches or decrypts a single value on demand.
//!
//! Adding a backend means implementing [`Connector`] and registering its
//! `kind` in [`build`].

pub mod sops;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AppError, Result};
use crate::store::Settings;

/// Persisted configuration of one connector instance.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorConfig {
    pub id: String,
    pub kind: String,
    pub name: String,
    /// Kind-specific settings (e.g. `{"root": "/path"}` for SOPS).
    /// Never store credentials here: connectors use the platform's own auth.
    #[serde(default)]
    pub settings: serde_json::Value,
}

/// One secret as listed by `scan`. Carries no value.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SecretEntry {
    /// Stable id: `<connector id>:<backend-specific locator>`.
    pub id: String,
    pub connector_id: String,
    pub connector_kind: String,
    /// Position in the source hierarchy (folders, file, vault, mount...).
    pub source_path: Vec<String>,
    /// Position inside the source item (nested keys).
    pub key_path: Vec<String>,
    /// Display-only metadata (encryption backend, last modified...).
    pub meta: BTreeMap<String, String>,
    /// Backend locator. Stays in the Rust process: the UI only ever sends ids.
    #[serde(skip)]
    pub locator: serde_json::Value,
}

#[derive(Default)]
pub struct ScanResult {
    pub entries: Vec<SecretEntry>,
    pub warnings: Vec<String>,
}

pub trait Connector: Send + Sync {
    #[allow(dead_code)] // part of the connector API; used by future multi-backend features
    fn config(&self) -> &ConnectorConfig;
    fn scan(&self) -> Result<ScanResult>;
    fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>>;
}

pub fn build(config: &ConnectorConfig, settings: &Settings) -> Result<Box<dyn Connector>> {
    match config.kind.as_str() {
        sops::KIND => Ok(Box::new(sops::SopsConnector::from_config(config, settings)?)),
        other => Err(AppError::msg(format!("Unknown connector type: {other}"))),
    }
}
