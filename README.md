# Secret Explorer

[![CI](https://github.com/Trascendtech/secret-explorer/actions/workflows/ci.yml/badge.svg)](https://github.com/Trascendtech/secret-explorer/actions/workflows/ci.yml)

A desktop app to browse and use secrets from many backends in one place. It supports
[SOPS](https://github.com/getsops/sops)-encrypted files in your git repositories,
[GCP Secret Manager](https://cloud.google.com/secret-manager) and Kubernetes clusters.

- **Explore SOPS files without decrypting them.** SOPS keeps keys in plaintext, so the
  whole tree (repo › folders › file › keys) is listed with no KMS calls. Values are
  decrypted one at a time, on demand, with your existing credentials. SOPS documents
  embedded as string values (for example inside Helm values) are found too.
- **Browse GCP Secret Manager** by project, optionally grouped by a label such as `env`.
  It reads the `latest` version on demand with your Application Default Credentials.
- **Explore Kubernetes secrets that live only in the cluster.** Pick a kubeconfig context
  and see, per namespace, its `Secret`s, the `SopsSecret`s of
  [sops-secrets-operator](https://github.com/isindir/sops-secrets-operator) (decrypted
  locally with `sops`) and the GCP Secret Manager references of `SecretProviderClass`
  objects (Secrets Store CSI driver). Each Secret shows where it comes from: the
  SopsSecret or SecretProviderClass that generates it, and the Argo CD app or Helm
  release that manages it. Namespaces you mark as protected (default: names containing
  `prod`) ask for a native confirmation before revealing or copying.
- **Two views of the same secrets.** *By source* mirrors where secrets live. *My
  organization* is your own layer of folders, favorites, aliases and tags. It only
  references secrets, and never changes the sources.
- **Safe by default.** Read-only. Values are never written to disk, *Copy* never sends
  the value through the UI, the clipboard is wiped after 30 s, and the app locks
  itself after a period of inactivity.
- **Built for more backends.** Every backend is a *connector* with the same two
  operations (`scan`, `reveal`). Vault, Azure Key Vault and AWS Secrets Manager are
  on the roadmap.

Built with [Tauri 2](https://tauri.app) (Rust core and a React UI).

## Requirements

- The `sops` binary (`brew install sops`). The app looks in `PATH`, `/opt/homebrew/bin` and
  `/usr/local/bin`, or you can set the path in *Settings*.
- Credentials for each backend. Secret Explorer never stores them: it uses each platform's
  own login. For GCP (KMS for SOPS, and Secret Manager), run
  `gcloud auth application-default login`. Listing Secret Manager needs
  `roles/secretmanager.viewer` and revealing needs `roles/secretmanager.secretAccessor`.
- For Kubernetes, a kubeconfig (`$KUBECONFIG` or `~/.kube/config`) and its auth plugin
  (for GKE, `gke-gcloud-auth-plugin`). The plugin is found through your login shell's
  `PATH`. Listing needs `list` on the chosen objects; revealing a `Secret` needs `get`.
  SopsSecrets only need KMS decrypt access, and SecretProviderClass references only need
  Secret Manager access.

## Development

```bash
npm install
npm run tauri dev      # run the app
npm test               # Rust unit tests
npm run tauri build    # produce an installer
```

Prerequisites: Node 20+, Rust stable and the [Tauri platform prerequisites](https://tauri.app/start/prerequisites/).

## Docs

- [ARCHITECTURE.md](ARCHITECTURE.md): components, the connector model, and the roadmap.
- [THREAT_MODEL.md](THREAT_MODEL.md): what is protected, against whom, and the known limits.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## License

[Apache-2.0](LICENSE) © Trascendtech
