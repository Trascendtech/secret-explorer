//! Connector abstraction.
//!
//! A connector exposes one secret backend (SOPS files, Vault, Azure Key Vault,
//! a cloud secret manager...) through the same two operations:
//!
//! * `scan` lists secrets as metadata only: where they live in their source
//!   hierarchy and how they are protected. It must not fetch values.
//! * `reveal` fetches or decrypts a single value on demand.
//!
//! Adding a backend means implementing [`Connector`], plus one arm in
//! [`prepare`] (validate new-source settings) and one in [`build`].

pub mod gcp_secret_manager;
pub mod kubernetes;
pub mod sops;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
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
    /// Position in the source hierarchy (folders, file, project, label...).
    pub source_path: Vec<String>,
    /// Position inside the source item (nested keys, or the secret name).
    pub key_path: Vec<String>,
    /// Display-only metadata (encryption backend, last modified...).
    pub meta: BTreeMap<String, String>,
    /// Reveal and copy need a native confirmation (e.g. production namespaces).
    /// Enforced in Rust, not by the webview.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub confirm: bool,
    /// Backend locator. Stays in the Rust process: the UI only ever sends ids.
    #[serde(skip)]
    pub locator: serde_json::Value,
}

#[derive(Default)]
pub struct ScanResult {
    pub entries: Vec<SecretEntry>,
    pub warnings: Vec<String>,
}

#[async_trait]
pub trait Connector: Send + Sync {
    #[allow(dead_code)] // part of the connector API
    fn config(&self) -> &ConnectorConfig;
    async fn scan(&self) -> Result<ScanResult>;
    async fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>>;
}

/// Validates and normalises the settings of a source the user is adding.
/// Returns the default display name and the settings to persist.
pub fn prepare(kind: &str, settings: serde_json::Value) -> Result<(String, serde_json::Value)> {
    match kind {
        sops::KIND => sops::prepare(settings),
        gcp_secret_manager::KIND => gcp_secret_manager::prepare(settings),
        kubernetes::KIND => kubernetes::prepare(settings),
        other => Err(AppError::msg(format!("Unknown connector type: {other}"))),
    }
}

pub async fn build(config: &ConnectorConfig, settings: &Settings) -> Result<Arc<dyn Connector>> {
    match config.kind.as_str() {
        sops::KIND => Ok(Arc::new(sops::SopsConnector::from_config(
            config, settings,
        )?)),
        gcp_secret_manager::KIND => Ok(Arc::new(
            gcp_secret_manager::GcpSecretManagerConnector::from_config(config).await?,
        )),
        kubernetes::KIND => Ok(Arc::new(
            kubernetes::KubernetesConnector::from_config(config, settings).await?,
        )),
        other => Err(AppError::msg(format!("Unknown connector type: {other}"))),
    }
}
