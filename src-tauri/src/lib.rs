mod connectors;
mod error;
mod store;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::{Manager, State};
use zeroize::Zeroizing;

use connectors::{Connector, ConnectorConfig, SecretEntry};
use error::{AppError, Result};
use store::{EncryptedStore, Organization, Settings};

struct AppState {
    store: Mutex<Option<EncryptedStore>>,
    init_error: Option<String>,
    /// Secrets seen in the last scan. `reveal`/`copy` only accept these ids,
    /// so the webview can never ask a connector for something arbitrary.
    index: Mutex<HashMap<String, SecretEntry>>,
    /// Built connectors, reused across calls (the GCP client keeps a connection
    /// pool). Cleared whenever sources or settings change.
    live: tokio::sync::Mutex<HashMap<String, Arc<dyn Connector>>>,
}

impl AppState {
    async fn connector(&self, id: &str) -> Result<Arc<dyn Connector>> {
        let mut live = self.live.lock().await;
        if let Some(c) = live.get(id) {
            return Ok(c.clone());
        }
        let (config, settings) = self.with_store(|s| {
            let c = s
                .data
                .connectors
                .iter()
                .find(|c| c.id == id)
                .cloned()
                .ok_or_else(|| AppError::msg("The source of this secret was removed"))?;
            Ok((c, s.data.settings.clone()))
        })?;
        let built = connectors::build(&config, &settings).await?;
        live.insert(id.to_string(), built.clone());
        Ok(built)
    }

    async fn invalidate(&self) {
        self.live.lock().await.clear();
    }

    fn with_store<T>(&self, f: impl FnOnce(&mut EncryptedStore) -> Result<T>) -> Result<T> {
        let mut guard = self.store.lock().unwrap();
        let store = guard.as_mut().ok_or_else(|| {
            AppError::msg(
                self.init_error
                    .clone()
                    .unwrap_or_else(|| "Store unavailable".into()),
            )
        })?;
        f(store)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicState {
    init_error: Option<String>,
    settings: Settings,
    connectors: Vec<ConnectorConfig>,
    organization: Organization,
    sops_binary: Option<String>,
    version: &'static str,
}

#[tauri::command]
fn get_state(state: State<'_, AppState>) -> PublicState {
    let guard = state.store.lock().unwrap();
    let data = guard.as_ref().map(|s| s.data.clone()).unwrap_or_default();
    PublicState {
        init_error: state.init_error.clone(),
        sops_binary: connectors::sops::resolve_sops_binary(&data.settings.sops_binary)
            .map(|p| p.display().to_string()),
        settings: data.settings,
        connectors: data.connectors,
        organization: data.organization,
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[tauri::command]
fn add_connector(
    state: State<'_, AppState>,
    kind: String,
    name: Option<String>,
    settings: serde_json::Value,
) -> Result<ConnectorConfig> {
    let (default_name, settings) = connectors::prepare(&kind, settings)?;
    let config = ConnectorConfig {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        kind,
        name: name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or(default_name),
        settings,
    };
    state.with_store(|s| {
        s.data.connectors.push(config.clone());
        s.save()
    })?;
    Ok(config)
}

#[tauri::command]
async fn remove_connector(state: State<'_, AppState>, id: String) -> Result<()> {
    state.with_store(|s| {
        s.data.connectors.retain(|c| c.id != id);
        s.save()
    })?;
    state
        .index
        .lock()
        .unwrap()
        .retain(|_, e| e.connector_id != id);
    state.invalidate().await;
    Ok(())
}

#[tauri::command]
fn rename_connector(state: State<'_, AppState>, id: String, name: String) -> Result<()> {
    state.with_store(|s| {
        if let Some(c) = s.data.connectors.iter_mut().find(|c| c.id == id) {
            c.name = name;
        }
        s.save()
    })
}

#[tauri::command]
async fn update_settings(state: State<'_, AppState>, settings: Settings) -> Result<()> {
    state.with_store(|s| {
        s.data.settings = settings;
        s.save()
    })?;
    state.invalidate().await;
    Ok(())
}

#[tauri::command]
fn save_organization(state: State<'_, AppState>, organization: Organization) -> Result<()> {
    state.with_store(|s| {
        s.data.organization = organization;
        s.save()
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorIssue {
    connector_id: String,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanResponse {
    entries: Vec<SecretEntry>,
    errors: Vec<ConnectorIssue>,
    warnings: Vec<ConnectorIssue>,
}

#[tauri::command]
async fn scan_all(state: State<'_, AppState>) -> Result<ScanResponse> {
    let ids: Vec<String> =
        state.with_store(|s| Ok(s.data.connectors.iter().map(|c| c.id.clone()).collect()))?;

    // Build (or reuse) every connector, then scan them all concurrently.
    let mut tasks = tokio::task::JoinSet::new();
    let mut resp = ScanResponse {
        entries: vec![],
        errors: vec![],
        warnings: vec![],
    };
    for id in ids {
        match state.connector(&id).await {
            Ok(conn) => {
                tasks.spawn(async move { (id, conn.scan().await) });
            }
            Err(e) => resp.errors.push(ConnectorIssue {
                connector_id: id,
                message: e.to_string(),
            }),
        }
    }
    while let Some(joined) = tasks.join_next().await {
        let (connector_id, r) = joined.map_err(|e| AppError::msg(e.to_string()))?;
        match r {
            Ok(scan) => {
                resp.entries.extend(scan.entries);
                resp.warnings
                    .extend(scan.warnings.into_iter().map(|message| ConnectorIssue {
                        connector_id: connector_id.clone(),
                        message,
                    }));
            }
            Err(e) => resp.errors.push(ConnectorIssue {
                connector_id,
                message: e.to_string(),
            }),
        }
    }
    *state.index.lock().unwrap() = resp
        .entries
        .iter()
        .map(|e| (e.id.clone(), e.clone()))
        .collect();
    Ok(resp)
}

/// Error text the UI treats as a silent cancel.
const CANCELLED: &str = "cancelled";

async fn reveal_inner(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    id: &str,
    prompt: Option<String>,
) -> Result<Zeroizing<String>> {
    let entry = state
        .index
        .lock()
        .unwrap()
        .get(id)
        .cloned()
        .ok_or_else(|| AppError::msg("Unknown secret. Refresh and try again."))?;
    if entry.confirm {
        confirm_reveal(app, &entry, prompt).await?;
    }
    state
        .connector(&entry.connector_id)
        .await?
        .reveal(&entry)
        .await
}

/// Native confirmation for protected secrets. It is shown by the Rust core,
/// so the webview cannot skip it; the UI only supplies the localized question,
/// and the secret's path is always appended here.
async fn confirm_reveal(
    app: &tauri::AppHandle,
    entry: &SecretEntry,
    prompt: Option<String>,
) -> Result<()> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    let what = [entry.source_path.as_slice(), entry.key_path.as_slice()]
        .concat()
        .join(" › ");
    let lead: String = prompt
        .unwrap_or_else(|| "This secret is in a protected namespace. Continue?".into())
        .chars()
        .take(200)
        .collect();
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .message(format!("{lead}\n\n{what}"))
        .title("Secret Explorer")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancel)
        .show(move |ok| {
            let _ = tx.send(ok);
        });
    if rx.await.unwrap_or(false) {
        Ok(())
    } else {
        Err(AppError::msg(CANCELLED))
    }
}

#[tauri::command]
fn list_kube_contexts() -> Result<connectors::kubernetes::KubeContexts> {
    connectors::kubernetes::list_contexts()
}

#[tauri::command]
async fn reveal_secret(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
    prompt: Option<String>,
) -> Result<String> {
    let value = reveal_inner(&app, &state, &id, prompt).await?;
    Ok(value.to_string())
}

/// Copies a secret without it ever passing through the webview, then wipes the
/// clipboard after the configured delay if it still holds that value.
#[tauri::command]
async fn copy_secret(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
    prompt: Option<String>,
) -> Result<u64> {
    let value = reveal_inner(&app, &state, &id, prompt).await?;
    let secs = state.with_store(|s| Ok(s.data.settings.clipboard_clear_secs))?;
    let mut clipboard =
        arboard::Clipboard::new().map_err(|e| AppError::msg(format!("Clipboard: {e}")))?;
    clipboard
        .set_text(value.as_str())
        .map_err(|e| AppError::msg(format!("Clipboard: {e}")))?;
    if secs > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            if let Ok(mut cb) = arboard::Clipboard::new() {
                let still_ours = cb
                    .get_text()
                    .map(Zeroizing::new)
                    .is_ok_and(|current| current.as_str() == value.as_str());
                if still_ours {
                    let _ = cb.set_text(String::new());
                }
            }
        });
    }
    Ok(secs)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let (store, init_error) = match app.path().app_data_dir() {
                Ok(dir) => {
                    let _ = std::fs::create_dir_all(&dir);
                    match EncryptedStore::open(dir.join("store.ttse")) {
                        Ok(s) => (Some(s), None),
                        Err(e) => (None, Some(e.to_string())),
                    }
                }
                Err(e) => (None, Some(e.to_string())),
            };
            app.manage(AppState {
                store: Mutex::new(store),
                init_error,
                index: Mutex::new(HashMap::new()),
                live: tokio::sync::Mutex::new(HashMap::new()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            add_connector,
            remove_connector,
            rename_connector,
            update_settings,
            save_organization,
            scan_all,
            reveal_secret,
            copy_secret,
            list_kube_contexts,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
