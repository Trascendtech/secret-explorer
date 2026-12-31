# Architecture

```
┌───────────────────────── Webview (React, untrusted) ───────────────────────┐
│ By source tree · My organization · Favorites · Detail · Settings            │
└──────────────── invoke(id) ───────────────────────────▲─────────────────────┘
                                                        │ metadata, one revealed value
┌──────────────────────────── Rust core (trusted) ──────┴─────────────────────┐
│ commands (lib.rs)       - the IPC boundary; accepts ids from the last scan only │
│ connectors/             - Connector trait + registry                             │
│   sops.rs               - scan: parse files offline · reveal: `sops --extract`   │
│   gcp_secret_manager.rs - scan: list secrets · reveal: access `latest` version   │
│ store.rs                - encrypted local store (settings, sources, organization)│
└────────────┬─────────────────────────────────┬──────────────────────────────────┘
             │                                 │
     OS keychain (store key)    sops binary → KMS / age / PGP / Vault / Azure
                                Secret Manager API (official Rust client, ADC)
```

## Connector model

```rust
#[async_trait]
pub trait Connector: Send + Sync {
    fn config(&self) -> &ConnectorConfig;
    async fn scan(&self) -> Result<ScanResult>;                   // metadata only
    async fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>>;
}
```

- `scan` returns `SecretEntry` values. Each has a stable `id`, its place in the source
  hierarchy (`sourcePath`), its place inside the item (`keyPath`), and display metadata.
  It must never fetch values.
- `reveal` returns one value. The backend-specific `locator` stays in Rust
  (`#[serde(skip)]`), so the UI can only refer to a secret by id.
- Connector instances are stored as `ConnectorConfig { id, kind, name, settings }`.
  `settings` is kind-specific and **must not hold credentials**: connectors use the
  platform's own auth (gcloud ADC, `VAULT_TOKEN`/agent, Azure CLI, AWS profiles...).
- The trait is async because cloud SDKs are. Connectors that block (walking folders,
  running `sops`) move that work to `spawn_blocking`.
- Built connectors are cached per source and reused (the GCP client keeps a connection
  pool). The cache is cleared when sources or settings change. `scan_all` scans every
  source concurrently, and one failing source does not hide the others.
- To add a backend:
  1. Implement the trait in `connectors/<kind>.rs`.
  2. Add `prepare` (validate the settings for a new source) and add one arm each in
     `connectors::prepare` and `connectors::build`.
  3. Add a form in `SettingsDialog.tsx`.

  The UI already renders any `sourcePath`/`keyPath` hierarchy, and any metadata keys
  listed in `META_FIELDS`.

### SOPS

- `scan` walks the folder. It skips hidden directories, `node_modules`, `target` and
  similar, and reads `*.yaml|yml|json|env` files that contain `ENC[AES256_GCM`. It
  lists every `ENC[...]` leaf. Values that `encrypted_regex` leaves in plaintext are
  not listed. The `sops:` block gives "protected by" (KMS resource ids, age
  recipients...) and last-modified.
- `reveal` runs `sops --decrypt --extract '["a"]["b"][0]' <file>` from the source
  root, after checking that the relative path cannot leave the root.
- **Embedded documents.** When a file has no top-level `sops:` block, string values
  that are themselves SOPS documents are found (for example a Helm value holding a
  `SopsSecret`). To reveal one, the document is copied, still encrypted, to a private
  temp file that is deleted right after.
- Not supported yet: multi-document YAML, INI, and binary files.

### GCP Secret Manager

- Settings: `{"project": "<id>", "groupByLabel": "<label key>" | null}`.
- Uses the official `google-cloud-secretmanager-v1` client with Application Default
  Credentials.
- `scan` lists the project's secrets. The hierarchy is
  `project › [label value | "(unlabeled)"] › secret`. Metadata includes the resource
  name, labels, creation time, CMEK key and next rotation.
- `reveal` reads `<secret>/versions/latest`. Binary payloads are rejected with a clear
  error.
- Not supported yet: regional secrets (`locations/*`), choosing a version other than
  `latest`, and listing across several projects from one source.

## Local store

`<app data>/store.ttse` holds `MAGIC | nonce(24) | XChaCha20-Poly1305(JSON)`. The
random 256-bit key lives in the OS keychain under the service
`com.trascendtech.secret-explorer`. The file holds settings, connector configs and the
organization layer: folders (which hold ids), favorites, tags and aliases. **No secret
values.** Writes are atomic and the file mode is `0600`.

## Organization layer

Folders, favorites, tags and aliases are keyed by secret id. If a secret disappears or
moves in its source, its references show as *orphans* instead of being dropped
silently. The user decides whether to remove them.

## Roadmap

1. **MVP (this release):** SOPS connector, both views, encrypted store, reveal and
   copy with auto-clear, idle lock.
2. **Connector SDK (done):** GCP Secret Manager connector, async trait, connector
   cache, and a settings form per connector type. Next: Vault, Azure Key Vault and AWS
   Secrets Manager, plus version history for cloud secrets.
3. **Hardening:**
   - Touch ID / Windows Hello to unlock.
   - Clipboard "concealed" flags so clipboard managers skip the value.
   - Bundle `sops` as a Tauri sidecar.
   - Signed and notarized releases.
4. **Browser extension:** an MV3 extension that talks to the app over Native Messaging.
   - One-time pairing with a key exchange.
   - An explicit secret ↔ origin mapping, with confirmation in the app for each fill.
   - The extension never stores secrets.
5. **Mobile:** Tauri iOS/Android, with cloud connectors only (Vault, Azure, Secret
   Manager) and OAuth per connector.
