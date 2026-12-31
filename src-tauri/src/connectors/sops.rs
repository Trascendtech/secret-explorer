//! SOPS connector.
//!
//! `scan` walks a folder and reads SOPS files *without decrypting them*: SOPS
//! keeps keys in plaintext and only the values are `ENC[...]`, so the whole
//! hierarchy can be listed without touching KMS. `reveal` shells out to the
//! official `sops` binary for one value, so every key type SOPS supports
//! (GCP/AWS KMS, Azure Key Vault, HashiCorp Vault, age, PGP) works with the
//! user's existing credentials.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use walkdir::{DirEntry, WalkDir};
use zeroize::Zeroizing;

use super::{Connector, ConnectorConfig, ScanResult, SecretEntry};
use crate::error::{AppError, Result};
use crate::store::Settings;

pub const KIND: &str = "sops";
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    "venv",
    "__pycache__",
];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum KeySeg {
    Index(usize),
    Key(String),
}

impl KeySeg {
    fn display(&self) -> String {
        match self {
            KeySeg::Key(k) => k.clone(),
            KeySeg::Index(i) => format!("[{i}]"),
        }
    }
    /// One step of a `sops --extract` expression, e.g. `["data"]` or `[0]`.
    fn extract(&self) -> String {
        match self {
            KeySeg::Key(k) => format!("[{}]", Value::String(k.clone())),
            KeySeg::Index(i) => format!("[{i}]"),
        }
    }
}

#[derive(Deserialize)]
struct SopsSettings {
    root: String,
}

#[derive(Clone)]
pub struct SopsConnector {
    config: ConnectorConfig,
    root: PathBuf,
    sops_bin: Option<PathBuf>,
}

/// Validates a new SOPS source: `{"root": "<folder>"}`.
pub fn prepare(settings: Value) -> Result<(String, Value)> {
    let s: SopsSettings =
        serde_json::from_value(settings).map_err(|_| AppError::msg("Choose a folder"))?;
    let root =
        fs::canonicalize(&s.root).map_err(|_| AppError::msg("That folder does not exist"))?;
    if !root.is_dir() {
        return Err(AppError::msg("Choose a folder, not a file"));
    }
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| root.display().to_string());
    Ok((name, json!({ "root": root.display().to_string() })))
}

impl SopsConnector {
    pub fn from_config(config: &ConnectorConfig, settings: &Settings) -> Result<Self> {
        let s: SopsSettings = serde_json::from_value(config.settings.clone())
            .map_err(|_| AppError::msg("SOPS source without a folder"))?;
        Ok(Self {
            config: config.clone(),
            root: PathBuf::from(s.root),
            sops_bin: resolve_sops_binary(&settings.sops_binary),
        })
    }
}

#[async_trait]
impl Connector for SopsConnector {
    fn config(&self) -> &ConnectorConfig {
        &self.config
    }

    // Walking folders and running `sops` block, so they run off the async runtime.
    async fn scan(&self) -> Result<ScanResult> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.scan_blocking())
            .await
            .map_err(|e| AppError::msg(e.to_string()))?
    }

    async fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>> {
        let (this, entry) = (self.clone(), entry.clone());
        tokio::task::spawn_blocking(move || this.reveal_blocking(&entry))
            .await
            .map_err(|e| AppError::msg(e.to_string()))?
    }
}

impl SopsConnector {
    fn scan_blocking(&self) -> Result<ScanResult> {
        if !self.root.is_dir() {
            return Err(AppError::msg(format!(
                "Folder not found: {}",
                self.root.display()
            )));
        }
        let mut result = ScanResult::default();
        let walker = WalkDir::new(&self.root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !skip_dir(e));
        for item in walker.filter_map(|e| e.ok()) {
            if !item.file_type().is_file() {
                continue;
            }
            let path = item.path();
            let Some(format) = Format::from_path(path) else {
                continue;
            };
            if item
                .metadata()
                .map(|m| m.len() > MAX_FILE_BYTES)
                .unwrap_or(true)
            {
                continue;
            }
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            if !content.contains("ENC[AES256_GCM") {
                continue;
            }
            let rel = path.strip_prefix(&self.root).unwrap_or(path);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            match parse_sops(&content, format) {
                Ok(docs) => {
                    let source_path: Vec<String> = rel_str.split('/').map(str::to_string).collect();
                    for doc in docs {
                        let mut meta = doc.meta.clone();
                        meta.insert("file".into(), rel_str.clone());
                        meta.insert("format".into(), format.name().into());
                        if !doc.embedded.is_empty() {
                            meta.insert("embeddedIn".into(), display_path(&doc.embedded));
                        }
                        let prefix = if doc.embedded.is_empty() {
                            String::new()
                        } else {
                            format!("{}>", serde_json::to_string(&doc.embedded)?)
                        };
                        for leaf in doc.leaves {
                            let id = format!(
                                "{}:{}#{}{}",
                                self.config.id,
                                rel_str,
                                prefix,
                                serde_json::to_string(&leaf)?
                            );
                            result.entries.push(SecretEntry {
                                id,
                                connector_id: self.config.id.clone(),
                                connector_kind: KIND.into(),
                                source_path: source_path.clone(),
                                key_path: doc
                                    .embedded
                                    .iter()
                                    .chain(leaf.iter())
                                    .map(KeySeg::display)
                                    .collect(),
                                meta: meta.clone(),
                                confirm: false,
                                locator: json!({
                                    "file": rel_str,
                                    "embedded": doc.embedded,
                                    "keyPath": leaf,
                                }),
                            });
                        }
                    }
                }
                Err(e) => result.warnings.push(format!("{rel_str}: {e}")),
            }
        }
        result
            .entries
            .sort_by(|a, b| (&a.source_path, &a.key_path).cmp(&(&b.source_path, &b.key_path)));
        Ok(result)
    }

    fn reveal_blocking(&self, entry: &SecretEntry) -> Result<Zeroizing<String>> {
        let bin = self.sops_bin.as_ref().ok_or_else(|| {
            AppError::msg(
                "The sops binary was not found. Install sops or set its path in Settings.",
            )
        })?;
        let rel = entry.locator["file"]
            .as_str()
            .ok_or_else(|| AppError::msg("Invalid locator"))?;
        let key_path: Vec<KeySeg> = serde_json::from_value(entry.locator["keyPath"].clone())?;
        let embedded: Vec<KeySeg> = match entry.locator.get("embedded") {
            Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
            _ => Vec::new(),
        };
        let file = self.safe_join(rel)?;
        let expr = extract_expr(&key_path);

        if embedded.is_empty() {
            let mut cmd = Command::new(bin);
            cmd.arg("--decrypt")
                .arg("--extract")
                .arg(&expr)
                .arg(&file)
                .current_dir(&self.root);
            return run_sops(cmd);
        }
        let content = fs::read_to_string(&file)?;
        let format = Format::from_path(&file).ok_or_else(|| AppError::msg("Unknown format"))?;
        let doc = parse_tree(&content, format).map_err(AppError::msg)?;
        let inner = get_path(&doc, &embedded)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AppError::msg("The embedded SOPS document moved. Refresh and try again.")
            })?;
        decrypt_document(bin, inner, "yaml", &expr, false)
    }
}

/// Decrypts one value of a SOPS document held in memory (an embedded block,
/// or an object read from a cluster). The document, still encrypted, is
/// written to a private temp file that is deleted when this returns.
/// `ignore_mac` skips the whole-document MAC; every value stays authenticated
/// by AES-GCM with its key path as additional data.
pub(crate) fn decrypt_document(
    bin: &Path,
    document: &str,
    input_type: &str,
    expr: &str,
    ignore_mac: bool,
) -> Result<Zeroizing<String>> {
    let mut tmp = tempfile::Builder::new()
        .prefix("secret-explorer-")
        .suffix(&format!(".{input_type}"))
        .tempfile()?;
    tmp.write_all(document.as_bytes())?;
    tmp.flush()?;
    let mut cmd = Command::new(bin);
    cmd.arg("--decrypt");
    if ignore_mac {
        cmd.arg("--ignore-mac");
    }
    cmd.arg("--extract")
        .arg(expr)
        .arg("--input-type")
        .arg(input_type)
        .arg("--output-type")
        .arg(input_type)
        .arg(tmp.path());
    run_sops(cmd)
}

/// One step of a `sops --extract` expression for a map key or list index.
pub(crate) fn extract_expr(path: &[KeySeg]) -> String {
    path.iter().map(KeySeg::extract).collect()
}

fn run_sops(mut cmd: Command) -> Result<Zeroizing<String>> {
    let output = cmd.output()?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(AppError::msg(friendly_sops_error(
            &String::from_utf8_lossy(&output.stderr),
        )));
    }
    let mut value = Zeroizing::new(
        String::from_utf8(stdout.to_vec())
            .map_err(|_| AppError::msg("The value is not valid UTF-8"))?,
    );
    if value.ends_with('\n') {
        value.pop();
    }
    Ok(value)
}

impl SopsConnector {
    /// Joins a relative path from a locator, refusing anything that escapes the root.
    fn safe_join(&self, rel: &str) -> Result<PathBuf> {
        let rel_path = Path::new(rel);
        if rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(AppError::msg("Invalid path"));
        }
        Ok(self.root.join(rel_path))
    }
}

fn skip_dir(e: &DirEntry) -> bool {
    if e.depth() == 0 || !e.file_type().is_dir() {
        return false;
    }
    let name = e.file_name().to_string_lossy();
    name.starts_with('.') || SKIP_DIRS.contains(&name.as_ref())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Format {
    Yaml,
    Json,
    Dotenv,
}

impl Format {
    fn from_path(p: &Path) -> Option<Self> {
        let name = p.file_name()?.to_string_lossy().to_lowercase();
        if name.ends_with(".yaml") || name.ends_with(".yml") {
            Some(Format::Yaml)
        } else if name.ends_with(".json") {
            Some(Format::Json)
        } else if name.ends_with(".env") || name.starts_with(".env") {
            Some(Format::Dotenv)
        } else {
            None
        }
    }
    fn name(self) -> &'static str {
        match self {
            Format::Yaml => "yaml",
            Format::Json => "json",
            Format::Dotenv => "dotenv",
        }
    }
}

/// One SOPS document: the whole file, or a document embedded as a string
/// value inside it (e.g. a Helm value holding a `SopsSecret`).
struct ParsedDoc {
    /// Path to the string value holding the document; empty for the file itself.
    embedded: Vec<KeySeg>,
    leaves: Vec<Vec<KeySeg>>,
    meta: BTreeMap<String, String>,
}

fn parse_tree(content: &str, format: Format) -> std::result::Result<Value, String> {
    match format {
        Format::Yaml => serde_yaml::from_str(content).map_err(|e| {
            if e.to_string().contains("more than one document") {
                "multi-document YAML is not supported yet".to_string()
            } else {
                format!("invalid YAML: {e}")
            }
        }),
        Format::Json => serde_json::from_str(content).map_err(|e| format!("invalid JSON: {e}")),
        Format::Dotenv => Err("not a tree format".into()),
    }
}

fn sops_doc(obj: &serde_json::Map<String, Value>, embedded: Vec<KeySeg>) -> Option<ParsedDoc> {
    let sops = obj.get("sops")?;
    let mut leaves = Vec::new();
    for (k, v) in obj {
        if k != "sops" {
            collect_leaves(v, &mut vec![KeySeg::Key(k.clone())], &mut leaves);
        }
    }
    Some(ParsedDoc {
        embedded,
        leaves,
        meta: sops_meta(sops),
    })
}

/// Finds string values that are themselves SOPS documents.
fn find_embedded(v: &Value, path: &mut Vec<KeySeg>, out: &mut Vec<ParsedDoc>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                path.push(KeySeg::Key(k.clone()));
                find_embedded(child, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                path.push(KeySeg::Index(i));
                find_embedded(child, path, out);
                path.pop();
            }
        }
        Value::String(s) if s.contains("ENC[AES256_GCM") && s.contains("sops") => {
            if let Ok(Value::Object(inner)) = serde_yaml::from_str::<Value>(s)
                && let Some(doc) = sops_doc(&inner, path.clone())
            {
                out.push(doc);
            }
        }
        _ => {}
    }
}

fn get_path<'a>(v: &'a Value, path: &[KeySeg]) -> Option<&'a Value> {
    path.iter().try_fold(v, |cur, seg| match seg {
        KeySeg::Key(k) => cur.get(k.as_str()),
        KeySeg::Index(i) => cur.get(*i),
    })
}

fn display_path(path: &[KeySeg]) -> String {
    path.iter()
        .map(KeySeg::display)
        .collect::<Vec<_>>()
        .join(".")
}

fn parse_sops(content: &str, format: Format) -> std::result::Result<Vec<ParsedDoc>, String> {
    match format {
        Format::Yaml | Format::Json => {
            let doc = parse_tree(content, format)?;
            let obj = doc.as_object().ok_or("the root is not a map")?;
            if let Some(d) = sops_doc(obj, Vec::new()) {
                return Ok(vec![d]);
            }
            let mut docs = Vec::new();
            find_embedded(&doc, &mut Vec::new(), &mut docs);
            if docs.is_empty() {
                return Err("no sops metadata".into());
            }
            Ok(docs)
        }
        Format::Dotenv => {
            let mut leaves = Vec::new();
            let mut meta = BTreeMap::new();
            let mut backends = Vec::new();
            let mut is_sops = false;
            for line in content.lines() {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let (k, v) = (k.trim(), v.trim());
                if let Some(mk) = k.strip_prefix("sops_") {
                    is_sops = true;
                    if mk == "lastmodified" {
                        meta.insert("lastModified".into(), v.to_string());
                    } else if [
                        "resource_id",
                        "recipient",
                        "vault_url",
                        "arn",
                        "fp",
                        "vault_address",
                    ]
                    .iter()
                    .any(|s| mk.ends_with(s))
                    {
                        backends.push(v.to_string());
                    }
                } else if v.starts_with("ENC[") {
                    leaves.push(vec![KeySeg::Key(k.to_string())]);
                }
            }
            if !is_sops {
                return Err("no sops metadata".into());
            }
            if !backends.is_empty() {
                meta.insert("encryption".into(), backends.join("\n"));
            }
            Ok(vec![ParsedDoc {
                embedded: Vec::new(),
                leaves,
                meta,
            }])
        }
    }
}

fn collect_leaves(v: &Value, path: &mut Vec<KeySeg>, out: &mut Vec<Vec<KeySeg>>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                path.push(KeySeg::Key(k.clone()));
                collect_leaves(child, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                path.push(KeySeg::Index(i));
                collect_leaves(child, path, out);
                path.pop();
            }
        }
        Value::String(s) if s.starts_with("ENC[") => out.push(path.clone()),
        _ => {}
    }
}

/// Summarises which keys protect the file. Never contains secret material:
/// only key identifiers (KMS resource ids, age recipients, fingerprints).
pub(crate) fn sops_meta(sops: &Value) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    if let Some(lm) = sops.get("lastmodified").and_then(Value::as_str) {
        meta.insert("lastModified".into(), lm.to_string());
    }
    let mut backends = Vec::new();
    collect_backends(sops, &mut backends);
    if let Some(groups) = sops.get("key_groups").and_then(Value::as_array) {
        for g in groups {
            collect_backends(g, &mut backends);
        }
    }
    if !backends.is_empty() {
        meta.insert("encryption".into(), backends.join("\n"));
    }
    meta
}

fn collect_backends(v: &Value, out: &mut Vec<String>) {
    let fields: &[(&str, &str, &[&str])] = &[
        ("gcp_kms", "GCP KMS", &["resource_id"]),
        ("kms", "AWS KMS", &["arn"]),
        ("azure_kv", "Azure Key Vault", &["vault_url", "name"]),
        (
            "hc_vault",
            "Vault",
            &["vault_address", "engine_path", "key_name"],
        ),
        ("age", "age", &["recipient"]),
        ("pgp", "PGP", &["fp"]),
    ];
    for (key, label, parts) in fields {
        if let Some(items) = v.get(*key).and_then(Value::as_array) {
            for item in items {
                let id: Vec<&str> = parts
                    .iter()
                    .filter_map(|p| item.get(*p).and_then(Value::as_str))
                    .collect();
                if !id.is_empty() {
                    out.push(format!("{label}: {}", id.join("/")));
                }
            }
        }
    }
}

fn friendly_sops_error(stderr: &str) -> String {
    let s = stderr.to_lowercase();
    if s.contains("could not find default credentials")
        || s.contains("application default credentials")
    {
        "No cloud credentials found. Run `gcloud auth application-default login` and try again."
            .into()
    } else if s.contains("permissiondenied") || s.contains("permission denied") || s.contains("403")
    {
        "Access denied by the key service (KMS). Check that your account can decrypt with that key."
            .into()
    } else if s.contains("invalid_grant") || s.contains("reauth") {
        "Your cloud session expired. Run `gcloud auth application-default login` again.".into()
    } else {
        let first: String = stderr.trim().chars().take(400).collect();
        format!("sops failed: {first}")
    }
}

pub fn resolve_sops_binary(custom: &str) -> Option<PathBuf> {
    let custom = custom.trim();
    if !custom.is_empty() {
        let p = PathBuf::from(custom);
        return p.is_file().then_some(p);
    }
    let exe = if cfg!(windows) { "sops.exe" } else { "sops" };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = env::var_os("PATH") {
        candidates.extend(env::split_paths(&path).map(|d| d.join(exe)));
    }
    // GUI apps on macOS start with a minimal PATH, so also try the usual places.
    for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        candidates.push(Path::new(d).join(exe));
    }
    if let Some(home) = env::var_os("HOME") {
        let home = PathBuf::from(home);
        candidates.push(home.join(".local/bin").join(exe));
        candidates.push(home.join("go/bin").join(exe));
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
apiVersion: v1
kind: Secret
metadata:
    name: odoo
stringData:
    DB_PASSWORD: ENC[AES256_GCM,data:abc,iv:x,tag:y,type:str]
    nested:
        - ENC[AES256_GCM,data:def,iv:x,tag:y,type:str]
        - plain
sops:
    gcp_kms:
        - resource_id: projects/p/locations/l/keyRings/r/cryptoKeys/k
    lastmodified: "2026-01-01T00:00:00Z"
    encrypted_regex: ^(data|stringData)$
    version: 3.9.0
"#;

    #[test]
    fn yaml_lists_only_encrypted_leaves() {
        let p = parse_sops(YAML, Format::Yaml).unwrap().remove(0);
        assert!(p.embedded.is_empty());
        assert_eq!(
            p.leaves,
            vec![
                vec![
                    KeySeg::Key("stringData".into()),
                    KeySeg::Key("DB_PASSWORD".into())
                ],
                vec![
                    KeySeg::Key("stringData".into()),
                    KeySeg::Key("nested".into()),
                    KeySeg::Index(0)
                ],
            ]
        );
        assert_eq!(
            p.meta["encryption"],
            "GCP KMS: projects/p/locations/l/keyRings/r/cryptoKeys/k"
        );
        assert_eq!(p.meta["lastModified"], "2026-01-01T00:00:00Z");
    }

    #[test]
    fn embedded_document_is_found() {
        let indented: String = YAML.lines().map(|l| format!("    {l}\n")).collect();
        let outer = format!("domain: x\nsecrets:\n  tenantSopsSecret: |\n{indented}");
        let docs = parse_sops(&outer, Format::Yaml).unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(display_path(&docs[0].embedded), "secrets.tenantSopsSecret");
        assert_eq!(docs[0].leaves.len(), 2);
        let tree = parse_tree(&outer, Format::Yaml).unwrap();
        assert!(
            get_path(&tree, &docs[0].embedded)
                .unwrap()
                .as_str()
                .unwrap()
                .contains("sops:")
        );
    }

    #[test]
    fn extract_expression_is_quoted() {
        let path = [KeySeg::Key("a\"b".into()), KeySeg::Index(2)];
        let expr: String = path.iter().map(KeySeg::extract).collect();
        assert_eq!(expr, r#"["a\"b"][2]"#);
    }

    #[test]
    fn dotenv_is_parsed() {
        let env = "API_KEY=ENC[AES256_GCM,data:z]\nsops_age__list_0__map_recipient=age1xyz\nsops_lastmodified=2026-01-01\n";
        let p = parse_sops(env, Format::Dotenv).unwrap().remove(0);
        assert_eq!(p.leaves, vec![vec![KeySeg::Key("API_KEY".into())]]);
        assert_eq!(p.meta["encryption"], "age1xyz");
    }

    /// Smoke test against a real folder. Prints counts and value lengths only.
    /// `SE_SMOKE_ROOT=/path cargo test smoke -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn smoke_real_folder() {
        let root = std::env::var("SE_SMOKE_ROOT").expect("set SE_SMOKE_ROOT");
        let cfg = ConnectorConfig {
            id: "smoke".into(),
            kind: KIND.into(),
            name: "smoke".into(),
            settings: json!({ "root": root }),
        };
        let c = SopsConnector::from_config(&cfg, &Settings::default()).unwrap();
        let r = c.scan_blocking().unwrap();
        let files: std::collections::BTreeSet<_> =
            r.entries.iter().map(|e| e.meta["file"].clone()).collect();
        println!(
            "files={} secrets={} warnings={}",
            files.len(),
            r.entries.len(),
            r.warnings.len()
        );
        for w in &r.warnings {
            println!("warning: {w}");
        }
        let embedded = r.entries.iter().find(|e| e.meta.contains_key("embeddedIn"));
        for e in r.entries.first().into_iter().chain(embedded) {
            println!(
                "first: {} / {:?} / {}",
                e.meta["file"],
                e.key_path,
                e.meta.get("encryption").cloned().unwrap_or_default()
            );
            match c.reveal_blocking(e) {
                Ok(v) => println!("reveal ok, length={}", v.len()),
                Err(err) => println!("reveal error: {err}"),
            }
        }
    }

    #[test]
    fn locator_cannot_escape_root() {
        let c = SopsConnector {
            config: ConnectorConfig {
                id: "x".into(),
                kind: KIND.into(),
                name: "x".into(),
                settings: Value::Null,
            },
            root: PathBuf::from("/tmp/root"),
            sops_bin: None,
        };
        assert!(c.safe_join("../etc/passwd").is_err());
        assert!(c.safe_join("/etc/passwd").is_err());
        assert!(c.safe_join("a/b.yaml").is_ok());
    }
}
