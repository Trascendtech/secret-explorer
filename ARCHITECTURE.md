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
│ store.rs                - encrypted local store (settings, sources, organization)│
└────────────┬─────────────────────────────────┬──────────────────────────────────┘
             │                                 │
     OS keychain (store key)         sops binary → KMS / age / PGP / Vault / Azure
```

## Connector model

```rust
pub trait Connector: Send + Sync {
    fn config(&self) -> &ConnectorConfig;
    fn scan(&self) -> Result<ScanResult>;                         // metadata only
    fn reveal(&self, entry: &SecretEntry) -> Result<Zeroizing<String>>;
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
- To add a backend, implement the trait in `connectors/<kind>.rs` and add one arm to
  `connectors::build`. The UI already renders any `sourcePath`/`keyPath` hierarchy.

### SOPS

- `scan` walks the folder. It skips hidden directories, `node_modules`, `target` and
  similar, and reads `*.yaml|yml|json|env` files that contain `ENC[AES256_GCM`. It
  lists every `ENC[...]` leaf. Values that `encrypted_regex` leaves in plaintext are
  not listed. The `sops:` block gives "protected by" (KMS resource ids, age
  recipients...) and last-modified.
- `reveal` runs `sops --decrypt --extract '["a"]["b"][0]' <file>` from the source
  root, after checking that the relative path cannot leave the root.
- Not supported yet: multi-document YAML, INI, and binary files.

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
2. **Connector SDK:** a second connector (GCP Secret Manager or Vault) to validate the
   abstraction; async trait; per-connector settings UI.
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
