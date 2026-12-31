# Secret Explorer

A desktop app to browse and use secrets from many backends in one place, starting
with [SOPS](https://github.com/getsops/sops)-encrypted files in your git repositories.

- **Explore SOPS files without decrypting them.** SOPS keeps keys in plaintext, so the
  whole tree (repo › folders › file › keys) is listed with no KMS calls. Values are
  decrypted one at a time, on demand, with your existing credentials.
- **Two views of the same secrets.** *By source* mirrors where secrets live. *My
  organization* is your own layer of folders, favorites, aliases and tags. It only
  references secrets, and never changes the sources.
- **Safe by default.** Read-only. Values are never written to disk, *Copy* never sends
  the value through the UI, the clipboard is wiped after 30 s, and the app locks
  itself after a period of inactivity.
- **Built for more backends.** Every backend is a *connector* with the same two
  operations (`scan`, `reveal`). Vault, Azure Key Vault and cloud secret managers are
  on the roadmap.

Built with [Tauri 2](https://tauri.app) (Rust core and a React UI).

## Requirements

- The `sops` binary (`brew install sops`). The app looks in `PATH`, `/opt/homebrew/bin` and
  `/usr/local/bin`, or you can set the path in *Settings*.
- Credentials for whatever protects your files. For GCP KMS:
  `gcloud auth application-default login`.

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
