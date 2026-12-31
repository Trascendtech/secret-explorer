# Threat model

## Assets

1. **Secret values** in the backends (SOPS files, and future connectors).
2. **Backend credentials** (gcloud ADC, Vault tokens...). These are owned by their own
   tools. Secret Explorer never reads or stores them.
3. **The local store:** source list, file paths, aliases and tags. This is sensitive
   metadata, not secrets.

## Trust boundaries

| Component | Trust | Why |
|---|---|---|
| Rust core | Trusted | Holds the store key in memory and runs connectors |
| Webview UI | Untrusted | Renders data from files; could be the target of injected content |
| `sops` binary | Trusted | Resolved from known paths or set by the user |
| Cloud APIs (Secret Manager) | Trusted over TLS | Official client with ADC; Google's IAM decides what each user can list or read |
| Source files | Untrusted input | They come from git and may be malformed or hostile |

## Controls

- **The IPC surface is limited to ids.**
  - The UI cannot pass file paths or key expressions to reveal. `reveal_secret` and
    `copy_secret` only accept ids produced by the last `scan`.
  - The locator never leaves Rust.
- **Path containment.** Locators are relative and cannot contain `..` or absolute
  components.
- **No arbitrary command execution.** `sops` is called with fixed arguments and no
  shell. The extract expression is built by JSON-quoting each key.
- **Values are never persisted.**
  - Values are held in `Zeroizing` buffers in Rust.
  - Copy goes from Rust straight to the clipboard and is wiped after N seconds, but
    only if the clipboard still holds that value.
  - A revealed value auto-hides in the UI and is dropped when the selection changes or
    the app locks.
- **The store is encrypted at rest** with XChaCha20-Poly1305, and its key lives in the
  OS keychain. Tampering is detected (AEAD with a format tag as AAD).
- **The webview is hardened.**
  - A strict CSP: no remote origins and no inline scripts.
  - `freezePrototype`.
  - Capabilities limited to `core:default`, the folder picker and confirm dialogs.
- **Least privilege per backend.** Listing and revealing are separate permissions
  (for example `secretmanager.viewer` vs `secretAccessor`). Someone who can only list
  sees the tree but cannot reveal values.
- **Read-only.** No connector writes to its source in this version.
- **Kubernetes listings drop values while parsing.** Listing Secrets returns their
  values, so the response is parsed into types that skip them and the buffer is zeroized.
  Only selected annotations are read, because `last-applied-configuration` can hold a
  copy of a Secret's data. Helm release records and cluster tokens are never listed.
- **Protected namespaces need a native confirmation.** The dialog is shown by the Rust
  core for entries the connector marked, so a compromised webview cannot reveal them
  silently. The UI only supplies the localized question; the secret's path is always
  added by the core.

## Out of scope / known limits

- **A compromised user session or OS.** Malware running as the user can read the
  keychain item, the clipboard or process memory. The same is true for any local
  secret manager.
- **The idle lock is a UI lock.** It hides revealed values, but unlocking needs no
  biometric or password yet (roadmap: Touch ID / Windows Hello).
- **Clipboard history.** Clipboard managers may record a copied value before it is
  wiped. Concealed-type flags are on the roadmap.
- **Revealed values pass through the webview** in order to be displayed. Use *Copy*
  when you do not need to see the value.
- **`sops` stderr** is shown in error messages, truncated. sops does not print
  plaintext on errors.
- **SopsSecrets read from a cluster may be decrypted without the MAC.** The API server
  reorders fields, so the document-wide SOPS MAC often cannot be checked. Each value
  is still authenticated (AES-GCM with its key path as additional data), so a value
  cannot be forged or moved between keys, but a removed or added value would go
  unnoticed. The object comes over the authenticated API server connection.
- **Exec auth plugins** from the kubeconfig run as the user, as they do with `kubectl`.
  The app resolves them through the login shell's PATH.
- **Cloud SDK buffers.** The payload returned by the Secret Manager client lives
  briefly in a buffer that we cannot zero. It is copied into a `Zeroizing` string and
  then dropped.

## Future: browser extension

The extension will be untrusted by default:

- No storage of values.
- Pairing with the app through Native Messaging and a key exchange.
- Fills are allowed only for origins the user mapped explicitly, with confirmation in
  the app for each fill.

This design gets its own review before it is implemented.
