import { useState } from "react";
import { confirm, open } from "@tauri-apps/plugin-dialog";
import { api, errorMessage, type ConnectorIssue, type PublicState, type Settings } from "../api";
import { t } from "../i18n";

interface Props {
  state: PublicState;
  errors: ConnectorIssue[];
  onClose: () => void;
  onChanged: () => void;
  onError: (msg: string) => void;
}

export function SettingsDialog({ state, errors, onClose, onChanged, onError }: Props) {
  const [s, setS] = useState<Settings>(state.settings);

  const run = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      onChanged();
    } catch (e) {
      onError(errorMessage(e));
    }
  };

  const num = (k: keyof Settings) => (
    <input
      type="number"
      min={0}
      value={s[k] as number}
      onChange={(e) => setS({ ...s, [k]: Math.max(0, Number(e.target.value) || 0) })}
    />
  );

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal>
        <header>
          <h2>{t("settings")}</h2>
          <button className="icon-btn" onClick={onClose} title={t("close")}>
            ✕
          </button>
        </header>

        <section>
          <h3>{t("sources")}</h3>
          <p className="muted small">{t("readOnly")}</p>
          <ul className="sources">
            {state.connectors.map((c) => {
              const err = errors.find((e) => e.connectorId === c.id);
              return (
                <li key={c.id}>
                  <div>
                    <input
                      className="source-name"
                      defaultValue={c.name}
                      onBlur={(e) =>
                        e.target.value.trim() &&
                        e.target.value !== c.name &&
                        run(() => api.renameConnector(c.id, e.target.value.trim()))
                      }
                    />
                    <div className="muted small">
                      {c.kind.toUpperCase()} · {String(c.settings.root ?? "")}
                    </div>
                    {err && <div className="error small">{err.message}</div>}
                  </div>
                  <button
                    onClick={async () => {
                      if (await confirm(t("confirmRemoveSource", { name: c.name }), { kind: "warning" }))
                        run(() => api.removeConnector(c.id));
                    }}
                  >
                    {t("remove")}
                  </button>
                </li>
              );
            })}
          </ul>
          <button
            className="primary"
            onClick={async () => {
              const dir = await open({ directory: true, multiple: false });
              if (typeof dir === "string") run(() => api.addSopsSource(dir));
            }}
          >
            + {t("addSopsFolder")}
          </button>
        </section>

        <section className="grid">
          <label className="field">
            <span>{t("sopsBinary")}</span>
            <input
              value={s.sopsBinary}
              placeholder={t("autoDetect")}
              onChange={(e) => setS({ ...s, sopsBinary: e.target.value })}
            />
            <small className={state.sopsBinary ? "muted" : "error"}>
              {state.sopsBinary ? t("detected", { path: state.sopsBinary }) : t("notDetected")}
            </small>
          </label>
          <label className="field">
            <span>{t("clipboardClear")}</span>
            {num("clipboardClearSecs")}
          </label>
          <label className="field">
            <span>{t("revealHide")}</span>
            {num("revealHideSecs")}
          </label>
          <label className="field">
            <span>{t("autoLock")}</span>
            {num("autoLockMinutes")}
          </label>
        </section>

        <footer>
          <span className="muted small">v{state.version}</span>
          <button className="primary" onClick={() => run(() => api.updateSettings(s)).then(onClose)}>
            {t("save")}
          </button>
        </footer>
      </div>
    </div>
  );
}
