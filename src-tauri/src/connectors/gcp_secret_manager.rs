//! GCP Secret Manager connector.
//!
//! Uses Google's official Rust client with Application Default Credentials,
//! the same credentials `gcloud auth application-default login` creates. No
//! credentials are stored by Secret Explorer.
//!
//! * `scan` lists the secrets of one project (metadata only: listing needs
//!   `secretmanager.secrets.list`, e.g. `roles/secretmanager.viewer`).
//! * `reveal` reads the `latest` version (needs
//!   `secretmanager.versions.access`, e.g. `roles/secretmanager.secretAccessor`).
//!
//! Hierarchy: `project › [label value] › secret`, where the optional label
//! (e.g. `env`) groups secrets the way the project already tags them.

use std::collections::BTreeMap;

use async_trait::async_trait;
use google_cloud_gax::paginator::ItemPaginator;
use google_cloud_secretmanager_v1::client::SecretManagerService;
use google_cloud_secretmanager_v1::model::Secret;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Connector, ConnectorConfig, ScanResult, SecretEntry};
use crate::error::{AppError, Result};

pub const KIND: &str = "gcp-secret-manager";
pub const UNLABELED: &str = "(unlabeled)";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcpSettings {
    project: String,
    #[serde(default)]
    group_by_label: Option<String>,
}

/// Validates a new source: `{"project": "<id>", "groupByLabel": "<label key>"?}`.
pub fn prepare(settings: Value) -> Result<(String, Value)> {
    let s: GcpSettings =
        serde_json::from_value(settings).map_err(|_| AppError::msg("Enter a GCP project id"))?;
    let project = s.project.trim().to_string();
    if !valid_project_id(&project) {
        return Err(AppError::msg(
            "Invalid project id: 6–30 characters, lowercase letters, digits and hyphens",
        ));
    }
    let label = s
        .group_by_label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());
    if let Some(l) = &label
        && !l
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(AppError::msg(
            "Label keys use lowercase letters, digits, _ and -",
        ));
    }
    Ok((
        format!("GCP · {project}"),
        json!({ "project": project, "groupByLabel": label }),
    ))
}

fn valid_project_id(p: &str) -> bool {
    (6..=30).contains(&p.len())
        && p.starts_with(|c: char| c.is_ascii_lowercase())
        && !p.ends_with('-')
        && p.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub struct GcpSecretManagerConnector {
    config: ConnectorConfig,
    project: String,
    group_by: Option<String>,
    client: SecretManagerService,
}

impl GcpSecretManagerConnector {
    pub async fn from_config(config: &ConnectorConfig) -> Result<Self> {
        let s: GcpSettings = serde_json::from_value(config.settings.clone())
            .map_err(|_| AppError::msg("GCP source without a project"))?;
        let client = SecretManagerService::builder()
            .build()
            .await
            .map_err(|e| AppError::msg(friendly_error(&e.to_string(), &s.project)))?;
        Ok(Self {
            config: config.clone(),
            project: s.project,
            group_by: s.group_by_label.filter(|l| !l.is_empty()),
            client,
        })
    }

    fn entry_for(&self, secret: &Secret) -> SecretEntry {
        let short = secret
            .name
            .rsplit_once("/secrets/")
            .map(|(_, n)| n.to_string())
            .unwrap_or_else(|| secret.name.clone());
        let mut source_path = vec![self.project.clone()];
        if let Some(label) = &self.group_by {
            source_path.push(
                secret
                    .labels
                    .get(label)
                    .cloned()
                    .unwrap_or_else(|| UNLABELED.to_string()),
            );
        }
        SecretEntry {
            id: format!("{}:{}", self.config.id, secret.name),
            connector_id: self.config.id.clone(),
            connector_kind: KIND.into(),
            source_path,
            key_path: vec![short],
            meta: secret_meta(secret),
            confirm: false,
            locator: json!({ "name": secret.name }),
        }
    }
}

#[async_trait]
impl Connector for GcpSecretManagerConnector {
    fn config(&self) -> &ConnectorConfig {
        &self.config
    }

    async fn scan(&self) -> Result<ScanResult> {
        let mut items = self
            .client
            .list_secrets()
            .set_parent(format!("projects/{}", self.project))
            .set_page_size(250)
            .by_item();
        let mut result = ScanResult::default();
        while let Some(secret) = items
            .next()
            .await
            .transpose()
            .map_err(|e| AppError::msg(friendly_error(&e.to_string(), &self.project)))?
        {
            result.entries.push(self.entry_for(&secret));
        }
        result
            .entries
            .sort_by(|a, b| (&a.source_path, &a.key_path).cmp(&(&b.source_path, &b.key_path)));
        Ok(result)
    }

    async fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>> {
        let name = entry.locator["name"]
            .as_str()
            // The API returns names with the project *number*, so only check the shape.
            .filter(|n| n.starts_with("projects/") && n.contains("/secrets/") && !n.contains(".."))
            .ok_or_else(|| AppError::msg("Invalid locator"))?;
        let resp = self
            .client
            .access_secret_version()
            .set_name(format!("{name}/versions/latest"))
            .send()
            .await
            .map_err(|e| AppError::msg(friendly_error(&e.to_string(), &self.project)))?;
        let data = resp.payload.map(|p| p.data).unwrap_or_default();
        let text = std::str::from_utf8(&data).map_err(|_| {
            AppError::msg("This secret holds binary data, which cannot be shown as text")
        })?;
        Ok(Zeroizing::new(text.to_string()))
    }
}

/// Display metadata. Contains no secret material.
fn secret_meta(s: &Secret) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert("resource".into(), s.name.clone());
    if let Some(ts) = &s.create_time
        && let Ok(Value::String(t)) = serde_json::to_value(ts)
    {
        meta.insert("created".into(), t);
    }
    if !s.labels.is_empty() {
        let mut labels: Vec<_> = s.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        labels.sort();
        meta.insert("labels".into(), labels.join("\n"));
    }
    let cmek = s
        .customer_managed_encryption
        .as_ref()
        .map(|c| c.kms_key_name.clone())
        .filter(|k| !k.is_empty());
    meta.insert(
        "encryption".into(),
        match cmek {
            Some(k) => format!("GCP KMS (CMEK): {k}"),
            None => "Google-managed key".into(),
        },
    );
    if let Some(r) = s
        .rotation
        .as_ref()
        .and_then(|r| r.next_rotation_time.as_ref())
        && let Ok(Value::String(t)) = serde_json::to_value(r)
    {
        meta.insert("nextRotation".into(), t);
    }
    meta
}

pub(crate) fn friendly_error(raw: &str, project: &str) -> String {
    let s = raw.to_lowercase();
    if s.contains("credentials")
        && (s.contains("not found") || s.contains("could not") || s.contains("default"))
    {
        "No Google credentials found. Run `gcloud auth application-default login` and try again."
            .into()
    } else if s.contains("invalid_grant") || s.contains("reauth") || s.contains("invalid_rapt") {
        "Your Google session expired. Run `gcloud auth application-default login` again.".into()
    } else if s.contains("service_disabled")
        || s.contains("has not been used")
        || s.contains("is disabled")
    {
        format!("The Secret Manager API is not enabled in project {project}.")
    } else if s.contains("permission_denied")
        || s.contains("permission denied")
        || s.contains("403")
    {
        format!(
            "Permission denied in project {project}. Listing needs roles/secretmanager.viewer; \
             revealing needs roles/secretmanager.secretAccessor."
        )
    } else if s.contains("not_found") || s.contains("404") {
        "Not found: the secret, or its latest version, no longer exists (or the version is disabled).".into()
    } else {
        let first: String = raw.trim().chars().take(400).collect();
        format!("Secret Manager error: {first}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connector(group_by: Option<&str>) -> GcpSecretManagerConnector {
        // A client that is never called: building it needs no network.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = rt.block_on(async {
            SecretManagerService::builder()
                .with_credentials(google_cloud_auth::credentials::anonymous::Builder::new().build())
                .build()
                .await
                .unwrap()
        });
        GcpSecretManagerConnector {
            config: ConnectorConfig {
                id: "c1".into(),
                kind: KIND.into(),
                name: "x".into(),
                settings: Value::Null,
            },
            project: "my-project".into(),
            group_by: group_by.map(str::to_string),
            client,
        }
    }

    #[test]
    fn prepare_validates_and_normalises() {
        let (name, s) =
            prepare(json!({ "project": " my-project-1 ", "groupByLabel": "" })).unwrap();
        assert_eq!(name, "GCP · my-project-1");
        assert_eq!(
            s,
            json!({ "project": "my-project-1", "groupByLabel": null })
        );
        assert!(prepare(json!({ "project": "Bad_Project" })).is_err());
        assert!(prepare(json!({ "project": "short" })).is_err());
        assert!(prepare(json!({ "project": "ok-project", "groupByLabel": "Env!" })).is_err());
    }

    #[test]
    fn entries_follow_project_and_label() {
        let mut secret = Secret::new().set_name("projects/my-project/secrets/db-password");
        secret.labels.insert("env".into(), "prod".into());
        let e = connector(Some("env")).entry_for(&secret);
        assert_eq!(e.source_path, vec!["my-project", "prod"]);
        assert_eq!(e.key_path, vec!["db-password"]);
        assert_eq!(e.id, "c1:projects/my-project/secrets/db-password");
        assert_eq!(e.meta["labels"], "env=prod");
        assert_eq!(e.meta["encryption"], "Google-managed key");

        let e2 = connector(Some("team")).entry_for(&secret);
        assert_eq!(e2.source_path, vec!["my-project", UNLABELED]);
        let e3 = connector(None).entry_for(&secret);
        assert_eq!(e3.source_path, vec!["my-project"]);
    }

    #[test]
    fn errors_are_actionable() {
        assert!(friendly_error("status: PERMISSION_DENIED", "p").contains("secretAccessor"));
        assert!(
            friendly_error(
                "SERVICE_DISABLED: Secret Manager API has not been used",
                "p"
            )
            .contains("not enabled")
        );
    }

    /// `SE_SMOKE_GCP_PROJECT=<id> cargo test smoke_gcp -- --ignored --nocapture`
    /// Prints counts and value length only.
    #[tokio::test]
    #[ignore]
    async fn smoke_gcp_project() {
        let project = std::env::var("SE_SMOKE_GCP_PROJECT").expect("set SE_SMOKE_GCP_PROJECT");
        let cfg = ConnectorConfig {
            id: "smoke".into(),
            kind: KIND.into(),
            name: "smoke".into(),
            settings: json!({ "project": project }),
        };
        let c = GcpSecretManagerConnector::from_config(&cfg).await.unwrap();
        let r = c.scan().await.unwrap();
        println!("secrets={}", r.entries.len());
        if let Some(e) = r.entries.first() {
            println!("first meta keys: {:?}", e.meta.keys().collect::<Vec<_>>());
            match c.reveal(e).await {
                Ok(v) => println!("reveal ok, length={}", v.len()),
                Err(err) => println!("reveal error: {err}"),
            }
        }
    }
}
