//! Kubernetes connector.
//!
//! Reads one kubeconfig context with the user's own credentials (exec plugins
//! such as `gke-gcloud-auth-plugin` included) and lists three kinds of objects:
//!
//! * `Secret`: one entry per key. `reveal` reads that one key.
//! * `SopsSecret` (sops-secrets-operator, `isindir.github.com`): keys are
//!   plaintext and values `ENC[...]`, so they are listed without decrypting.
//!   `reveal` decrypts locally with `sops` and the user's KMS access, without
//!   needing permission to read the Secrets the operator generates.
//! * `SecretProviderClass` (Secrets Store CSI driver) with the GKE or GCP
//!   provider: one entry per referenced Secret Manager secret. `reveal` reads
//!   it from Secret Manager with Application Default Credentials.
//!
//! Listing Secrets returns their values, so list responses are parsed into
//! types that skip every value (`IgnoredAny`) and the response buffer is
//! zeroized. Annotations are never read whole: `kubectl apply` keeps a full
//! copy of a Secret, values included, in `last-applied-configuration`.
//!
//! Helm release records, service-account and bootstrap tokens are not listed.
//! The connector never writes to the cluster.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::sync::OnceLock;

use async_trait::async_trait;
use base64::Engine;
use google_cloud_secretmanager_v1::client::SecretManagerService;
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

use super::sops::{KeySeg, decrypt_document, extract_expr, resolve_sops_binary, sops_meta};
use super::{Connector, ConnectorConfig, ScanResult, SecretEntry, gcp_secret_manager};
use crate::error::{AppError, Result};
use crate::store::Settings;

pub const KIND: &str = "kubernetes";
const SOPS_GROUP: &str = "isindir.github.com";
const SPC_API: &str = "/apis/secrets-store.csi.x-k8s.io/v1";
/// Never listed: Helm release records hold a whole release (values included),
/// and tokens are credentials of the cluster itself.
const HIDDEN_TYPES: &[&str] = &[
    "helm.sh/release.v1",
    "kubernetes.io/service-account-token",
    "bootstrap.kubernetes.io/token",
];

// ---------------------------------------------------------------- settings

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
struct K8sSettings {
    context: String,
    /// Empty: every namespace the user can list.
    #[serde(default)]
    namespaces: Vec<String>,
    #[serde(default = "yes")]
    secrets: bool,
    #[serde(default = "yes")]
    sops_secrets: bool,
    #[serde(default = "yes")]
    secret_provider_classes: bool,
    /// Namespaces containing this text need a confirmation to reveal or copy.
    #[serde(default = "default_protect")]
    protect: String,
}

fn yes() -> bool {
    true
}

fn default_protect() -> String {
    "prod".into()
}

/// Validates a new source:
/// `{"context", "namespaces"?, "secrets"?, "sopsSecrets"?, "secretProviderClasses"?, "protect"?}`.
pub fn prepare(settings: Value) -> Result<(String, Value)> {
    let contexts = list_contexts()?.contexts;
    let s = normalize(settings, &contexts)?;
    Ok((
        format!("k8s · {}", short_context(&s.context)),
        serde_json::to_value(&s)?,
    ))
}

fn normalize(settings: Value, contexts: &[String]) -> Result<K8sSettings> {
    let mut s: K8sSettings = serde_json::from_value(settings)
        .map_err(|_| AppError::msg("Choose a Kubernetes context"))?;
    s.context = s.context.trim().to_string();
    if !contexts.contains(&s.context) {
        return Err(AppError::msg(format!(
            "The context \"{}\" is not in your kubeconfig",
            s.context
        )));
    }
    let mut ns: Vec<String> = s
        .namespaces
        .iter()
        .flat_map(|n| n.split([',', ' ', '\n']))
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    ns.sort();
    ns.dedup();
    if let Some(bad) = ns.iter().find(|n| !valid_label(n)) {
        return Err(AppError::msg(format!("Invalid namespace: {bad}")));
    }
    s.namespaces = ns;
    s.protect = s.protect.trim().to_lowercase();
    if !(s.secrets || s.sops_secrets || s.secret_provider_classes) {
        return Err(AppError::msg("Choose at least one kind of object to list"));
    }
    Ok(s)
}

/// `gke_project_zone_cluster` → `cluster`; `arn:...:cluster/name` → `name`.
fn short_context(c: &str) -> &str {
    match c.strip_prefix("gke_") {
        Some(rest) => rest.rsplit('_').next().unwrap_or(c),
        None => c.rsplit('/').next().unwrap_or(c),
    }
}

/// RFC 1123 label (namespaces).
fn valid_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// RFC 1123 subdomain (object names).
fn valid_name(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// Secret data keys.
fn valid_key(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ------------------------------------------------------------- kubeconfig

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeContexts {
    pub contexts: Vec<String>,
    pub current: Option<String>,
}

/// Context names from the user's kubeconfig (`$KUBECONFIG` or `~/.kube/config`).
pub fn list_contexts() -> Result<KubeContexts> {
    let kc = read_kubeconfig()?;
    Ok(KubeContexts {
        contexts: kc.contexts.iter().map(|c| c.name.clone()).collect(),
        current: kc.current_context,
    })
}

fn read_kubeconfig() -> Result<Kubeconfig> {
    Kubeconfig::read().map_err(|e| AppError::msg(format!("Could not read your kubeconfig: {e}")))
}

/// Desktop apps start with a minimal PATH, so exec plugins such as
/// `gke-gcloud-auth-plugin` (and the `gcloud` they call) are not found.
/// Resolves the plugin to an absolute path and hands it the user's PATH.
fn prepare_exec(kc: &mut Kubeconfig) {
    let dirs = search_path();
    let path = std::env::join_paths(dirs).ok();
    for ai in &mut kc.auth_infos {
        let Some(exec) = ai.auth_info.as_mut().and_then(|a| a.exec.as_mut()) else {
            continue;
        };
        if let Some(cmd) = exec.command.clone()
            && !cmd.contains(['/', '\\'])
            && let Some(abs) = find_in(dirs, &cmd)
        {
            exec.command = Some(abs.display().to_string());
        }
        if let Some(path) = &path {
            let mut env = exec.env.take().unwrap_or_default();
            if !env
                .iter()
                .any(|e| e.get("name").is_some_and(|n| n == "PATH"))
            {
                env.push(HashMap::from([
                    ("name".to_string(), "PATH".to_string()),
                    ("value".to_string(), path.to_string_lossy().to_string()),
                ]));
            }
            exec.env = Some(env);
        }
    }
}

fn find_in(dirs: &[PathBuf], cmd: &str) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{cmd}.exe"), cmd.to_string()]
    } else {
        vec![cmd.to_string()]
    };
    dirs.iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
}

fn search_path() -> &'static [PathBuf] {
    static DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    DIRS.get_or_init(|| {
        let mut dirs = Vec::new();
        if let Some(p) = login_shell_path() {
            dirs.extend(std::env::split_paths(&p));
        }
        if let Some(p) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&p));
        }
        for d in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/opt/homebrew/share/google-cloud-sdk/bin",
            "/usr/local/share/google-cloud-sdk/bin",
            "/usr/lib/google-cloud-sdk/bin",
            "/snap/bin",
        ] {
            dirs.push(PathBuf::from(d));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            for d in ["google-cloud-sdk/bin", ".local/bin", "bin", "go/bin"] {
                dirs.push(home.join(d));
            }
        }
        let mut seen = HashSet::new();
        dirs.retain(|d| !d.as_os_str().is_empty() && seen.insert(d.clone()));
        dirs
    })
}

/// The PATH of the user's interactive login shell (where SDK installers add
/// themselves), read once with a timeout.
#[cfg(unix)]
fn login_shell_path() -> Option<OsString> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let shell = std::env::var("SHELL").ok().filter(|s| s.starts_with('/'))?;
    let mut child = Command::new(shell)
        .args(["-ilc", "printf '\\n__SE_PATH__%s' \"$PATH\""])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        let _ = tx.send(s);
    });
    let out = rx.recv_timeout(Duration::from_secs(5)).ok();
    let _ = child.kill();
    let _ = child.wait();
    let path = out?.rsplit_once("__SE_PATH__")?.1.trim().to_string();
    (!path.is_empty()).then(|| path.into())
}

#[cfg(not(unix))]
fn login_shell_path() -> Option<OsString> {
    None
}

// ------------------------------------------------------------- API shapes

#[derive(Deserialize)]
struct Page<T> {
    items: Vec<T>,
    #[serde(default)]
    metadata: PageMeta,
}

#[derive(Deserialize, Default)]
struct PageMeta {
    #[serde(default, rename = "continue")]
    cont: Option<String>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
struct Meta {
    name: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    creation_timestamp: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: Annotations,
    #[serde(default)]
    owner_references: Vec<OwnerRef>,
}

/// Only these annotations are read: others may hold values (see module docs).
#[derive(Deserialize, Default, Clone)]
struct Annotations {
    #[serde(rename = "argocd.argoproj.io/tracking-id")]
    argocd: Option<String>,
    #[serde(rename = "meta.helm.sh/release-name")]
    helm: Option<String>,
    #[serde(rename = "cert-manager.io/certificate-name")]
    certificate: Option<String>,
}

#[derive(Deserialize, Clone)]
struct OwnerRef {
    kind: String,
    name: String,
}

#[derive(Deserialize)]
struct SecretObj {
    metadata: Meta,
    #[serde(default, rename = "type")]
    kind: String,
    /// Keys only: the values are skipped while parsing.
    #[serde(default)]
    data: Option<BTreeMap<String, IgnoredAny>>,
}

#[derive(Deserialize)]
struct SopsSecretObj {
    metadata: Meta,
    #[serde(default)]
    spec: SopsSpec,
    #[serde(default)]
    sops: Value,
}

#[derive(Deserialize, Default)]
struct SopsSpec {
    #[serde(default, rename = "secretTemplates")]
    templates: Vec<SopsTemplate>,
}

#[derive(Deserialize)]
struct SopsTemplate {
    name: String,
    #[serde(default, rename = "stringData")]
    string_data: Option<BTreeMap<String, IgnoredAny>>,
    #[serde(default)]
    data: Option<BTreeMap<String, IgnoredAny>>,
}

#[derive(Deserialize)]
struct SpcObj {
    metadata: Meta,
    #[serde(default)]
    spec: SpcSpec,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SpcSpec {
    #[serde(default)]
    provider: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    #[serde(default)]
    secret_objects: Vec<SpcSecretObject>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpcSecretObject {
    secret_name: String,
    #[serde(default)]
    data: Vec<SpcData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpcData {
    key: String,
    object_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcpObject {
    resource_name: String,
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

/// `(file name, Secret Manager resource)` pairs of a GKE/GCP SecretProviderClass.
fn spc_gcp_objects(spec: &SpcSpec) -> Option<Vec<(String, String)>> {
    if !matches!(spec.provider.as_str(), "gke" | "gcp") {
        return None;
    }
    let raw = spec.parameters.get("secrets")?;
    let objs: Vec<GcpObject> = serde_yaml::from_str(raw).ok()?;
    Some(
        objs.into_iter()
            .map(|o| {
                let file = o.file_name.or(o.path).unwrap_or_else(|| {
                    o.resource_name
                        .split("/secrets/")
                        .nth(1)
                        .and_then(|r| r.split('/').next())
                        .unwrap_or(&o.resource_name)
                        .to_string()
                });
                (file, o.resource_name)
            })
            .collect(),
    )
}

// ----------------------------------------------------------------- entries

/// Builds entries from listed objects. Pure, so it is unit-tested.
fn build_entries(
    cid: &str,
    s: &K8sSettings,
    secrets: &[SecretObj],
    sops: &[SopsSecretObj],
    spcs: &[SpcObj],
    warnings: &mut Vec<String>,
) -> Vec<SecretEntry> {
    let protected = |ns: &str| {
        !s.protect.is_empty()
            && (ns.to_lowercase().contains(&s.protect)
                || s.context.to_lowercase().contains(&s.protect))
    };
    let entry = |m: &Meta,
                 kind: &str,
                 key_path: Vec<String>,
                 mut meta: BTreeMap<String, String>,
                 locator: Value| {
        meta.insert("namespace".into(), m.namespace.clone());
        meta.insert("object".into(), format!("{kind}/{}", m.name));
        if let Some(t) = &m.creation_timestamp {
            meta.insert("created".into(), t.clone());
        }
        if let Some(app) = m
            .annotations
            .argocd
            .as_deref()
            .and_then(|t| t.split(':').next())
        {
            meta.insert("managedBy".into(), format!("Argo CD · {app}"));
        } else if let Some(r) = &m.annotations.helm {
            meta.insert("managedBy".into(), format!("Helm · {r}"));
        } else if let Some(by) = m.labels.get("app.kubernetes.io/managed-by") {
            meta.insert("managedBy".into(), by.clone());
        }
        let confirm = protected(&m.namespace);
        if confirm {
            meta.insert("protected".into(), "yes".into());
        }
        SecretEntry {
            id: format!(
                "{cid}:{}/{kind}/{}#{}",
                m.namespace,
                m.name,
                serde_json::to_string(&key_path).unwrap_or_default()
            ),
            connector_id: cid.to_string(),
            connector_kind: KIND.into(),
            source_path: vec![m.namespace.clone(), format!("{kind} {}", m.name)],
            key_path,
            meta,
            confirm,
            locator,
        }
    };

    // (namespace, synced Secret name) → (class name, key → resource).
    let mut synced: HashMap<(String, String), (String, HashMap<String, String>)> = HashMap::new();
    let mut other_providers = BTreeMap::<String, usize>::new();
    let mut out = Vec::new();

    for spc in spcs {
        let Some(objects) = spc_gcp_objects(&spc.spec) else {
            *other_providers
                .entry(spc.spec.provider.clone())
                .or_default() += 1;
            continue;
        };
        let by_file: HashMap<&str, &str> = objects
            .iter()
            .map(|(f, r)| (f.as_str(), r.as_str()))
            .collect();
        for so in &spc.spec.secret_objects {
            let keys = so
                .data
                .iter()
                .filter_map(|d| {
                    by_file
                        .get(d.object_name.as_str())
                        .map(|r| (d.key.clone(), r.to_string()))
                })
                .collect();
            synced.insert(
                (spc.metadata.namespace.clone(), so.secret_name.clone()),
                (spc.metadata.name.clone(), keys),
            );
        }
        if !s.secret_provider_classes {
            continue;
        }
        let targets: Vec<&str> = spc
            .spec
            .secret_objects
            .iter()
            .map(|o| o.secret_name.as_str())
            .collect();
        for (file, resource) in &objects {
            let mut meta = BTreeMap::new();
            meta.insert("provider".into(), spc.spec.provider.clone());
            meta.insert("resource".into(), resource.clone());
            meta.insert("encryption".into(), "GCP Secret Manager".into());
            if !targets.is_empty() {
                meta.insert("syncedTo".into(), targets.join("\n"));
            }
            out.push(entry(
                &spc.metadata,
                "SecretProviderClass",
                vec![file.clone()],
                meta,
                json!({ "kind": "SecretProviderClass", "resource": resource }),
            ));
        }
    }
    if s.secret_provider_classes {
        for (provider, n) in other_providers {
            warnings.push(format!(
                "{n} SecretProviderClass object(s) use the \"{provider}\" provider; only the GKE and GCP providers are listed."
            ));
        }
    }

    for sec in secrets {
        if HIDDEN_TYPES.contains(&sec.kind.as_str()) {
            continue;
        }
        let m = &sec.metadata;
        let spc = synced.get(&(m.namespace.clone(), m.name.clone()));
        let owner = m
            .owner_references
            .iter()
            .find(|o| o.kind == "SopsSecret")
            .map(|o| format!("SopsSecret {}", o.name))
            .or_else(|| {
                m.annotations
                    .certificate
                    .as_ref()
                    .map(|c| format!("cert-manager Certificate {c}"))
            });
        for key in sec.data.iter().flat_map(|d| d.keys()) {
            let mut meta = BTreeMap::new();
            meta.insert("secretType".into(), sec.kind.clone());
            if let Some((class, keys)) = spc {
                let res = keys.get(key).map(|r| format!(" → {r}")).unwrap_or_default();
                meta.insert("origin".into(), format!("SecretProviderClass {class}{res}"));
            } else if let Some(o) = &owner {
                meta.insert("origin".into(), o.clone());
            }
            meta.insert("encryption".into(), "Kubernetes Secret (base64)".into());
            out.push(entry(
                m,
                "Secret",
                vec![key.clone()],
                meta,
                json!({ "kind": "Secret", "namespace": m.namespace, "name": m.name, "key": key }),
            ));
        }
    }

    for ss in sops {
        let m = &ss.metadata;
        let mut base = sops_meta(&ss.sops);
        let backends = base.remove("encryption").unwrap_or_default();
        base.insert(
            "encryption".into(),
            if backends.is_empty() {
                "SOPS".into()
            } else {
                format!("SOPS · {backends}")
            },
        );
        for (i, t) in ss.spec.templates.iter().enumerate() {
            for (field, keys) in [("stringData", &t.string_data), ("data", &t.data)] {
                for key in keys.iter().flat_map(|k| k.keys()) {
                    let mut meta = base.clone();
                    meta.insert("generates".into(), format!("Secret {}", t.name));
                    out.push(entry(
                        m,
                        "SopsSecret",
                        vec![t.name.clone(), key.clone()],
                        meta,
                        json!({
                            "kind": "SopsSecret", "namespace": m.namespace, "name": m.name,
                            "template": i, "templateName": t.name, "field": field, "key": key,
                        }),
                    ));
                }
            }
        }
    }

    out.sort_by(|a, b| (&a.source_path, &a.key_path).cmp(&(&b.source_path, &b.key_path)));
    out
}

// --------------------------------------------------------------- connector

pub struct KubernetesConnector {
    config: ConnectorConfig,
    s: K8sSettings,
    client: kube::Client,
    sops_bin: Option<PathBuf>,
    gcp: OnceCell<SecretManagerService>,
}

impl KubernetesConnector {
    pub async fn from_config(config: &ConnectorConfig, settings: &Settings) -> Result<Self> {
        let s: K8sSettings = serde_json::from_value(config.settings.clone())
            .map_err(|_| AppError::msg("Kubernetes source without a context"))?;
        let mut kc = read_kubeconfig()?;
        prepare_exec(&mut kc);
        let opts = KubeConfigOptions {
            context: Some(s.context.clone()),
            ..Default::default()
        };
        let cfg = kube::Config::from_custom_kubeconfig(kc, &opts)
            .await
            .map_err(|e| AppError::msg(format!("Context {}: {}", s.context, chain(&e))))?;
        let client = kube::Client::try_from(cfg)
            .map_err(|e| AppError::msg(friendly_kube_error(&e, &s.context)))?;
        Ok(Self {
            config: config.clone(),
            s,
            client,
            sops_bin: resolve_sops_binary(&settings.sops_binary),
            gcp: OnceCell::new(),
        })
    }

    async fn get_text(&self, path: &str) -> std::result::Result<Zeroizing<String>, kube::Error> {
        let req = http::Request::get(path)
            .body(Vec::new())
            .map_err(kube::Error::HttpError)?;
        self.client.request_text(req).await.map(Zeroizing::new)
    }

    fn err(&self, e: &kube::Error) -> String {
        friendly_kube_error(e, &self.s.context)
    }

    /// Lists a resource in the configured namespaces (or all of them).
    /// `Ok(None)` when the API does not exist (CRD not installed).
    async fn list<T: DeserializeOwned>(
        &self,
        api: &str,
        plural: &str,
    ) -> std::result::Result<Option<Vec<T>>, String> {
        let bases: Vec<String> = if self.s.namespaces.is_empty() {
            vec![format!("{api}/{plural}")]
        } else {
            self.s
                .namespaces
                .iter()
                .map(|ns| format!("{api}/namespaces/{ns}/{plural}"))
                .collect()
        };
        let mut items = Vec::new();
        for base in bases {
            let mut token: Option<String> = None;
            loop {
                let mut url = format!("{base}?limit=250");
                if let Some(t) = &token {
                    url.push_str("&continue=");
                    url.push_str(&percent_encode(t));
                }
                let text = match self.get_text(&url).await {
                    Ok(t) => t,
                    Err(kube::Error::Api(s)) if s.code == 404 => return Ok(None),
                    Err(e) => return Err(format!("{plural}: {}", self.err(&e))),
                };
                let page: Page<T> = serde_json::from_str(&text)
                    .map_err(|e| format!("{plural}: unexpected response ({e})"))?;
                items.extend(page.items);
                match page.metadata.cont.filter(|c| !c.is_empty()) {
                    Some(c) => token = Some(c),
                    None => break,
                }
            }
        }
        Ok(Some(items))
    }

    async fn sops_api(&self) -> std::result::Result<Option<String>, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Group {
            preferred_version: Version,
        }
        #[derive(Deserialize)]
        struct Version {
            version: String,
        }
        match self.get_text(&format!("/apis/{SOPS_GROUP}")).await {
            Ok(t) => {
                let g: Group = serde_json::from_str(&t).map_err(|e| e.to_string())?;
                Ok(Some(format!(
                    "/apis/{SOPS_GROUP}/{}",
                    g.preferred_version.version
                )))
            }
            Err(kube::Error::Api(s)) if s.code == 404 => Ok(None),
            Err(e) => Err(format!("sopssecrets: {}", self.err(&e))),
        }
    }

    async fn list_sops(&self) -> std::result::Result<Option<Vec<SopsSecretObj>>, String> {
        match self.sops_api().await? {
            Some(api) => self.list(&api, "sopssecrets").await,
            None => Ok(None),
        }
    }

    async fn reveal_secret(&self, ns: &str, name: &str, key: &str) -> Result<Zeroizing<String>> {
        let text = self
            .get_text(&format!("/api/v1/namespaces/{ns}/secrets/{name}"))
            .await
            .map_err(|e| AppError::msg(self.err(&e)))?;
        let b64 = pick_data(&text, key)?.ok_or_else(|| {
            AppError::msg("That key is no longer in the Secret. Refresh and try again.")
        })?;
        decode_b64_text(&b64)
    }

    async fn reveal_sops(&self, loc: &Value) -> Result<Zeroizing<String>> {
        let bin = self.sops_bin.clone().ok_or_else(|| {
            AppError::msg(
                "The sops binary was not found. Install sops or set its path in Settings.",
            )
        })?;
        let (ns, name) = (str_field(loc, "namespace")?, str_field(loc, "name")?);
        let (field, key) = (str_field(loc, "field")?, str_field(loc, "key")?);
        let idx = loc["template"]
            .as_u64()
            .ok_or_else(|| AppError::msg("Invalid locator"))? as usize;
        if !valid_label(ns)
            || !valid_name(name)
            || !valid_key(key)
            || !matches!(field, "stringData" | "data")
        {
            return Err(AppError::msg("Invalid locator"));
        }
        let api = self
            .sops_api()
            .await
            .map_err(AppError::msg)?
            .ok_or_else(|| AppError::msg("SopsSecret is no longer installed in this cluster"))?;
        let text = self
            .get_text(&format!("{api}/namespaces/{ns}/sopssecrets/{name}"))
            .await
            .map_err(|e| AppError::msg(self.err(&e)))?;
        let obj: Value = serde_json::from_str(&text)?;
        let template = &obj["spec"]["secretTemplates"][idx];
        if template["name"].as_str() != loc["templateName"].as_str()
            || template[field].get(key).is_none()
        {
            return Err(AppError::msg(
                "The SopsSecret changed. Refresh and try again.",
            ));
        }
        let expr = extract_expr(&[
            KeySeg::Key("spec".into()),
            KeySeg::Key("secretTemplates".into()),
            KeySeg::Index(idx),
            KeySeg::Key(field.into()),
            KeySeg::Key(key.into()),
        ]);
        let docs: Vec<String> = sops_candidates(&obj)
            .iter()
            .map(|d| d.to_string())
            .collect();
        let value = tokio::task::spawn_blocking(move || decrypt_candidates(&bin, &docs, &expr))
            .await
            .map_err(|e| AppError::msg(e.to_string()))??;
        if field == "data" {
            decode_b64_text(&value)
        } else {
            Ok(value)
        }
    }

    async fn reveal_gcp(&self, resource: &str) -> Result<Zeroizing<String>> {
        let valid = resource.starts_with("projects/")
            && resource.contains("/secrets/")
            && !resource.contains("..")
            && !resource.contains(char::is_whitespace);
        if !valid {
            return Err(AppError::msg("Invalid locator"));
        }
        let project = resource.split('/').nth(1).unwrap_or_default().to_string();
        if resource.contains("/locations/") {
            return Err(AppError::msg(
                "Regional Secret Manager secrets cannot be revealed yet.",
            ));
        }
        let name = if resource.contains("/versions/") {
            resource.to_string()
        } else {
            format!("{resource}/versions/latest")
        };
        let client = self
            .gcp
            .get_or_try_init(|| async {
                SecretManagerService::builder().build().await.map_err(|e| {
                    AppError::msg(gcp_secret_manager::friendly_error(&e.to_string(), &project))
                })
            })
            .await?;
        let resp = client
            .access_secret_version()
            .set_name(name)
            .send()
            .await
            .map_err(|e| {
                AppError::msg(gcp_secret_manager::friendly_error(&e.to_string(), &project))
            })?;
        let data = Zeroizing::new(resp.payload.map(|p| p.data.to_vec()).unwrap_or_default());
        let text = std::str::from_utf8(&data).map_err(|_| {
            AppError::msg("This secret holds binary data, which cannot be shown as text")
        })?;
        Ok(Zeroizing::new(text.to_string()))
    }
}

#[async_trait]
impl Connector for KubernetesConnector {
    fn config(&self) -> &ConnectorConfig {
        &self.config
    }

    async fn scan(&self) -> Result<ScanResult> {
        let s = &self.s;
        let (secrets, sops, spcs) = tokio::join!(
            async {
                if s.secrets {
                    self.list::<SecretObj>("/api/v1", "secrets").await
                } else {
                    Ok(None)
                }
            },
            async {
                if s.sops_secrets {
                    self.list_sops().await
                } else {
                    Ok(None)
                }
            },
            async {
                // Also read for Secrets: they show which class synced them.
                if s.secret_provider_classes || s.secrets {
                    self.list::<SpcObj>(SPC_API, "secretproviderclasses").await
                } else {
                    Ok(None)
                }
            },
        );
        let mut result = ScanResult::default();
        let mut errors = Vec::new();
        let secrets: Vec<SecretObj> = or_empty(secrets, s.secrets, &mut errors);
        let sops: Vec<SopsSecretObj> = or_empty(sops, s.sops_secrets, &mut errors);
        let spcs: Vec<SpcObj> = or_empty(spcs, s.secret_provider_classes, &mut errors);
        let requested = [s.secrets, s.sops_secrets, s.secret_provider_classes]
            .iter()
            .filter(|w| **w)
            .count();
        if errors.len() == requested {
            return Err(AppError::msg(errors.join("\n")));
        }
        result.warnings.extend(errors);
        result.entries = build_entries(
            &self.config.id,
            s,
            &secrets,
            &sops,
            &spcs,
            &mut result.warnings,
        );
        Ok(result)
    }

    async fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>> {
        let loc = &entry.locator;
        match loc["kind"].as_str() {
            Some("Secret") => {
                let (ns, name, key) = (
                    str_field(loc, "namespace")?,
                    str_field(loc, "name")?,
                    str_field(loc, "key")?,
                );
                if !valid_label(ns) || !valid_name(name) || !valid_key(key) {
                    return Err(AppError::msg("Invalid locator"));
                }
                self.reveal_secret(ns, name, key).await
            }
            Some("SopsSecret") => self.reveal_sops(loc).await,
            Some("SecretProviderClass") => self.reveal_gcp(str_field(loc, "resource")?).await,
            _ => Err(AppError::msg("Invalid locator")),
        }
    }
}

// ----------------------------------------------------------------- helpers

/// The listed objects, or none when that list failed (the error is kept
/// only if the user asked for that kind).
fn or_empty<T>(
    r: std::result::Result<Option<Vec<T>>, String>,
    wanted: bool,
    errors: &mut Vec<String>,
) -> Vec<T> {
    match r {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => {
            if wanted {
                errors.push(e);
            }
            Vec::new()
        }
    }
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .ok_or_else(|| AppError::msg("Invalid locator"))
}

fn decode_b64_text(b64: &str) -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim().as_bytes())
            .map_err(|_| AppError::msg("The value is not valid base64"))?,
    );
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        AppError::msg("This value holds binary data, which cannot be shown as text")
    })?;
    Ok(Zeroizing::new(text.to_string()))
}

/// Tries each candidate document with the MAC checked, then falls back to the
/// first one without it (see [`sops_candidates`]).
fn decrypt_candidates(
    bin: &std::path::Path,
    docs: &[String],
    expr: &str,
) -> Result<Zeroizing<String>> {
    for doc in docs {
        match decrypt_document(bin, doc, "json", expr, false) {
            Ok(v) => return Ok(v),
            Err(e) if e.to_string().contains("MAC mismatch") => continue,
            Err(e) => return Err(e),
        }
    }
    decrypt_document(bin, &docs[0], "json", expr, true)
}

/// The SOPS MAC covers every value of the original file *in file order*, but
/// the API server sorts keys and adds metadata, so the stored object no longer
/// matches it. These candidates rebuild the usual layout of a SopsSecret file
/// (`apiVersion, kind, metadata{name[, namespace]}, spec` with templates as
/// `name, type, labels, annotations, stringData, data`). When none matches the
/// MAC, the caller decrypts without it: each value is still authenticated by
/// AES-GCM with its key path as additional data, so a value cannot be altered
/// or moved, only the whole-document guarantee is lost.
fn sops_candidates(obj: &Value) -> Vec<Value> {
    let md = &obj["metadata"];
    let mut spec = obj["spec"].clone();
    if let Some(ts) = obj["spec"]["secretTemplates"].as_array() {
        spec["secretTemplates"] = Value::Array(ts.iter().map(canonical_template).collect());
    }
    let build = |meta: Value| {
        json!({
            "apiVersion": obj["apiVersion"],
            "kind": obj["kind"],
            "metadata": meta,
            "spec": spec,
            "sops": obj["sops"],
        })
    };
    vec![
        build(json!({ "name": md["name"] })),
        build(json!({ "name": md["name"], "namespace": md["namespace"] })),
    ]
}

fn canonical_template(t: &Value) -> Value {
    const ORDER: [&str; 6] = [
        "name",
        "type",
        "labels",
        "annotations",
        "stringData",
        "data",
    ];
    let mut out = Map::new();
    for k in ORDER {
        if let Some(v) = t.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    if let Some(obj) = t.as_object() {
        for (k, v) in obj {
            if !out.contains_key(k) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

/// Reads `data[key]` from a Secret's JSON without materialising other values.
fn pick_data(json: &str, key: &str) -> Result<Option<Zeroizing<String>>> {
    struct Top<'a>(&'a str);
    struct Data<'a>(&'a str);

    impl<'de> DeserializeSeed<'de> for Top<'_> {
        type Value = Option<Zeroizing<String>>;
        fn deserialize<D: Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            d.deserialize_map(self)
        }
    }
    impl<'de> Visitor<'de> for Top<'_> {
        type Value = Option<Zeroizing<String>>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a Secret")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut m: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = None;
            while let Some(k) = m.next_key::<String>()? {
                if k == "data" {
                    out = m.next_value_seed(Data(self.0))?;
                } else {
                    m.next_value::<IgnoredAny>()?;
                }
            }
            Ok(out)
        }
    }
    impl<'de> DeserializeSeed<'de> for Data<'_> {
        type Value = Option<Zeroizing<String>>;
        fn deserialize<D: Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            d.deserialize_option(self)
        }
    }
    impl<'de> Visitor<'de> for Data<'_> {
        type Value = Option<Zeroizing<String>>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("Secret data")
        }
        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D: Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            d.deserialize_map(self)
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut m: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = None;
            while let Some(k) = m.next_key::<String>()? {
                if k == self.0 {
                    out = Some(Zeroizing::new(m.next_value::<String>()?));
                } else {
                    m.next_value::<IgnoredAny>()?;
                }
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_str(json);
    Top(key)
        .deserialize(&mut de)
        .map_err(|e| AppError::msg(format!("Unexpected Secret format: {e}")))
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut cur = e.source();
    while let Some(s) = cur {
        let t = s.to_string();
        if !parts.iter().any(|p| p.contains(&t)) {
            parts.push(t);
        }
        cur = s.source();
    }
    let all = parts.join(": ");
    all.chars().take(500).collect()
}

fn friendly_kube_error(e: &kube::Error, context: &str) -> String {
    match e {
        kube::Error::Api(s) => match s.code {
            401 => format!(
                "The cluster of {context} rejected your credentials. Sign in again (for GKE: gcloud auth login)."
            ),
            403 => format!("Permission denied: {}", s.message),
            404 => format!("Not found: {}", s.message),
            code => format!("Kubernetes API error {code}: {}", s.message),
        },
        other => {
            let text = chain(other);
            let lower = text.to_lowercase();
            if lower.contains("exec") || lower.contains("auth") || lower.contains("token") {
                format!("Could not authenticate with context {context}: {text}")
            } else {
                format!("Could not reach the cluster of context {context}: {text}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> K8sSettings {
        normalize(json!({ "context": "ctx" }), &["ctx".to_string()]).unwrap()
    }

    #[test]
    fn settings_are_validated() {
        let ctx = ["gke_p_z_cluster".to_string()];
        let s = normalize(
            json!({ "context": " gke_p_z_cluster ", "namespaces": ["b, a", "a"], "protect": " PROD " }),
            &ctx,
        )
        .unwrap();
        assert_eq!(s.namespaces, vec!["a", "b"]);
        assert_eq!(s.protect, "prod");
        assert!(s.secrets && s.sops_secrets && s.secret_provider_classes);
        assert!(normalize(json!({ "context": "other" }), &ctx).is_err());
        assert!(
            normalize(
                json!({ "context": "gke_p_z_cluster", "namespaces": ["Bad_NS"] }),
                &ctx
            )
            .is_err()
        );
        assert!(
            normalize(
                json!({ "context": "gke_p_z_cluster", "secrets": false, "sopsSecrets": false, "secretProviderClasses": false }),
                &ctx
            )
            .is_err()
        );
        assert_eq!(short_context("gke_proj_us-central1-a_demo"), "demo");
        assert_eq!(short_context("arn:aws:eks:r:1:cluster/demo"), "demo");
        assert_eq!(short_context("minikube"), "minikube");
    }

    #[test]
    fn listing_skips_values() {
        let page = r#"{"items":[
          {"metadata":{"name":"db","namespace":"dev-a","annotations":{
             "kubectl.kubernetes.io/last-applied-configuration":"{\"data\":{\"password\":\"c2VjcmV0\"}}",
             "argocd.argoproj.io/tracking-id":"app-a:/Secret:dev-a/db"}},
           "type":"Opaque","data":{"password":"c2VjcmV0","user":"dXNlcg=="}},
          {"metadata":{"name":"sh.helm.release.v1.x.v1","namespace":"dev-a"},"type":"helm.sh/release.v1","data":{"release":"eA=="}}
        ],"metadata":{}}"#;
        let p: Page<SecretObj> = serde_json::from_str(page).unwrap();
        let mut w = vec![];
        let entries = build_entries("c", &settings(), &p.items, &[], &[], &mut w);
        assert_eq!(entries.len(), 2, "helm release records are hidden");
        let e = &entries[0];
        assert_eq!(e.source_path, vec!["dev-a", "Secret db"]);
        assert_eq!(e.key_path, vec!["password"]);
        assert_eq!(e.meta["managedBy"], "Argo CD · app-a");
        assert!(!e.confirm);
        let shown = serde_json::to_string(&entries).unwrap();
        assert!(!shown.contains("c2VjcmV0") && !shown.contains("dXNlcg"));
    }

    #[test]
    fn provider_classes_link_synced_secrets() {
        let spc: SpcObj = serde_json::from_value(json!({
            "metadata": {"name": "tenant-secrets", "namespace": "prod-x"},
            "spec": {
                "provider": "gke",
                "parameters": {"secrets": "- resourceName: \"projects/p/secrets/x-pass/versions/latest\"\n  fileName: \"pass\"\n"},
                "secretObjects": [{"secretName": "creds", "type": "Opaque", "data": [{"key": "password", "objectName": "pass"}]}]
            }
        }))
        .unwrap();
        let sec: SecretObj = serde_json::from_value(json!({
            "metadata": {"name": "creds", "namespace": "prod-x"}, "type": "Opaque", "data": {"password": "eA=="}
        }))
        .unwrap();
        let mut w = vec![];
        let entries = build_entries("c", &settings(), &[sec], &[], &[spc], &mut w);
        assert_eq!(entries.len(), 2);
        let secret = entries
            .iter()
            .find(|e| e.locator["kind"] == "Secret")
            .unwrap();
        assert_eq!(
            secret.meta["origin"],
            "SecretProviderClass tenant-secrets → projects/p/secrets/x-pass/versions/latest"
        );
        assert!(secret.confirm, "prod namespaces need confirmation");
        let class = entries
            .iter()
            .find(|e| e.locator["kind"] == "SecretProviderClass")
            .unwrap();
        assert_eq!(class.key_path, vec!["pass"]);
        assert_eq!(
            class.locator["resource"],
            "projects/p/secrets/x-pass/versions/latest"
        );
        assert_eq!(class.meta["syncedTo"], "creds");
    }

    #[test]
    fn sops_secrets_list_templates() {
        let ss: SopsSecretObj = serde_json::from_value(json!({
            "apiVersion": "isindir.github.com/v1alpha3", "kind": "SopsSecret",
            "metadata": {"name": "app", "namespace": "dev-a"},
            "spec": {"secretTemplates": [{"name": "app-env", "stringData": {"TOKEN": "ENC[AES256_GCM,data:x]"}}]},
            "sops": {"gcp_kms": [{"resource_id": "projects/p/locations/l/keyRings/r/cryptoKeys/k"}]}
        }))
        .unwrap();
        let mut w = vec![];
        let entries = build_entries("c", &settings(), &[], &[ss], &[], &mut w);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key_path, vec!["app-env", "TOKEN"]);
        assert_eq!(entries[0].meta["generates"], "Secret app-env");
        assert!(entries[0].meta["encryption"].starts_with("SOPS · GCP KMS"));
        assert_eq!(entries[0].locator["field"], "stringData");
    }

    #[test]
    fn candidates_restore_file_layout() {
        let obj = json!({
            "apiVersion": "v", "kind": "SopsSecret",
            "metadata": {"name": "n", "namespace": "ns", "uid": "u", "annotations": {"a": "b"}},
            "spec": {"secretTemplates": [{"stringData": {"k": "ENC"}, "type": "Opaque", "name": "n"}]},
            "sops": {"mac": "m"},
            "status": {"message": "Healthy"}
        });
        let c = sops_candidates(&obj);
        assert_eq!(
            c[0].to_string(),
            r#"{"apiVersion":"v","kind":"SopsSecret","metadata":{"name":"n"},"spec":{"secretTemplates":[{"name":"n","type":"Opaque","stringData":{"k":"ENC"}}]},"sops":{"mac":"m"}}"#
        );
        assert_eq!(c[1]["metadata"], json!({"name": "n", "namespace": "ns"}));
    }

    #[test]
    fn pick_data_reads_one_key() {
        let j = r#"{"kind":"Secret","data":{"a":"QQ==","b":"Qg=="},"metadata":{"name":"x"}}"#;
        assert_eq!(pick_data(j, "b").unwrap().unwrap().as_str(), "Qg==");
        assert!(pick_data(j, "c").unwrap().is_none());
        assert!(pick_data(r#"{"data":null}"#, "a").unwrap().is_none());
        assert_eq!(decode_b64_text("Qg==").unwrap().as_str(), "B");
    }

    #[test]
    fn names_are_checked() {
        assert!(valid_label("dev-app") && !valid_label("../x") && !valid_label("-a"));
        assert!(valid_name("sh.helm.x") && !valid_name("a/b"));
        assert!(valid_key(".dockerconfigjson") && !valid_key("a/b"));
        assert_eq!(percent_encode("a+b/c="), "a%2Bb%2Fc%3D");
    }

    /// `SE_SMOKE_K8S_CONTEXT=<ctx> SE_SMOKE_K8S_NAMESPACE=<ns> cargo test smoke_k8s -- --ignored --nocapture`
    /// Prints counts and value lengths only.
    #[tokio::test]
    #[ignore]
    async fn smoke_k8s() {
        let ctx = std::env::var("SE_SMOKE_K8S_CONTEXT").expect("set SE_SMOKE_K8S_CONTEXT");
        let ns = std::env::var("SE_SMOKE_K8S_NAMESPACE").expect("set SE_SMOKE_K8S_NAMESPACE");
        let (_, settings) = prepare(json!({ "context": ctx, "namespaces": [ns] })).unwrap();
        let cfg = ConnectorConfig {
            id: "smoke".into(),
            kind: KIND.into(),
            name: "smoke".into(),
            settings,
        };
        let c = KubernetesConnector::from_config(&cfg, &Settings::default())
            .await
            .unwrap();
        let r = c.scan().await.unwrap();
        println!("entries={} warnings={:?}", r.entries.len(), r.warnings);
        for kind in ["Secret", "SopsSecret", "SecretProviderClass"] {
            let of_kind: Vec<_> = r
                .entries
                .iter()
                .filter(|e| e.locator["kind"] == kind)
                .collect();
            println!("{kind}: {}", of_kind.len());
            if let Some(e) = of_kind.first() {
                match c.reveal(e).await {
                    Ok(v) => println!("  reveal ok, length={}", v.len()),
                    Err(err) => println!("  reveal error: {err}"),
                }
            }
        }
    }
}
