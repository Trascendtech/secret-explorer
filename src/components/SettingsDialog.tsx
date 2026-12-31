import { useState } from "react";
import { confirm, open } from "@tauri-apps/plugin-dialog";
import {
  api,
  errorMessage,
  type ConnectorConfig,
  type ConnectorIssue,
  type PublicState,
  type Settings,
} from "../api";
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
  const [gcp, setGcp] = useState<{ project: string; label: string } | null>(null);
  const [kube, setKube] = useState<KubeForm | null>(null);

  const openKube = async () => {
    try {
      const k = await api.listKubeContexts();
      setKube({
        contexts: k.contexts,
        context: k.current ?? k.contexts[0] ?? "",
        namespaces: "",
        secrets: true,
        sopsSecrets: true,
        spc: true,
        protect: "prod",
      });
    } catch (e) {
      onError(errorMessage(e));
    }
  };

  /** Runs an action, reports errors, and resolves to whether it succeeded. */
  const run = async (fn: () => Promise<unknown>): Promise<boolean> => {
    try {
      await fn();
      onChanged();
      return true;
    } catch (e) {
      onError(errorMessage(e));
      return false;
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
                    <div className="muted small">{describe(c)}</div>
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
          {gcp ? (
            <form
              className="add-form"
              onSubmit={(e) => {
                e.preventDefault();
                run(() =>
                  api.addConnector("gcp-secret-manager", {
                    project: gcp.project,
                    groupByLabel: gcp.label || null,
                  }),
                ).then((ok) => ok && setGcp(null));
              }}
            >
              <label className="field">
                <span>{t("gcpProject")}</span>
                <input
                  autoFocus
                  required
                  value={gcp.project}
                  placeholder="my-project-123"
                  onChange={(e) => setGcp({ ...gcp, project: e.target.value })}
                />
              </label>
              <label className="field">
                <span>{t("gcpGroupByLabel")}</span>
                <input
                  value={gcp.label}
                  placeholder="env"
                  onChange={(e) => setGcp({ ...gcp, label: e.target.value })}
                />
                <small className="muted">{t("gcpGroupHint")}</small>
              </label>
              <p className="muted small">{t("gcpAuthHint")}</p>
              <div className="row-buttons">
                <button type="button" onClick={() => setGcp(null)}>
                  {t("cancel")}
                </button>
                <button type="submit" className="primary">
                  {t("add")}
                </button>
              </div>
            </form>
          ) : kube ? (
            <form
              className="add-form"
              onSubmit={(e) => {
                e.preventDefault();
                run(() =>
                  api.addConnector("kubernetes", {
                    context: kube.context,
                    namespaces: kube.namespaces.split(",").map((n) => n.trim()).filter(Boolean),
                    secrets: kube.secrets,
                    sopsSecrets: kube.sopsSecrets,
                    secretProviderClasses: kube.spc,
                    protect: kube.protect,
                  }),
                ).then((ok) => ok && setKube(null));
              }}
            >
              {kube.contexts.length === 0 ? (
                <p className="error small">{t("kubeNoContexts")}</p>
              ) : (
                <label className="field">
                  <span>{t("kubeContext")}</span>
                  <select value={kube.context} onChange={(e) => setKube({ ...kube, context: e.target.value })}>
                    {kube.contexts.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <label className="field">
                <span>{t("kubeNamespaces")}</span>
                <input
                  value={kube.namespaces}
                  placeholder="dev-app, staging-app"
                  onChange={(e) => setKube({ ...kube, namespaces: e.target.value })}
                />
                <small className="muted">{t("kubeNamespacesHint")}</small>
              </label>
              <fieldset className="kinds">
                <legend>{t("kubeKinds")}</legend>
                {(
                  [
                    ["secrets", "kubeSecrets"],
                    ["sopsSecrets", "kubeSopsSecrets"],
                    ["spc", "kubeSpc"],
                  ] as const
                ).map(([k, label]) => (
                  <label key={k} className="check">
                    <input
                      type="checkbox"
                      checked={kube[k]}
                      onChange={(e) => setKube({ ...kube, [k]: e.target.checked })}
                    />
                    {t(label)}
                  </label>
                ))}
              </fieldset>
              <label className="field">
                <span>{t("kubeProtect")}</span>
                <input value={kube.protect} onChange={(e) => setKube({ ...kube, protect: e.target.value })} />
              </label>
              <p className="muted small">{t("kubeAuthHint")}</p>
              <div className="row-buttons">
                <button type="button" onClick={() => setKube(null)}>
                  {t("cancel")}
                </button>
                <button type="submit" className="primary" disabled={!kube.context}>
                  {t("add")}
                </button>
              </div>
            </form>
          ) : (
            <div className="row-buttons">
              <button
                className="primary"
                onClick={async () => {
                  const dir = await open({ directory: true, multiple: false });
                  if (typeof dir === "string") run(() => api.addConnector("sops", { root: dir }));
                }}
              >
                + {t("addSopsFolder")}
              </button>
              <button onClick={() => setGcp({ project: "", label: "" })}>☁ {t("addGcpProject")}</button>
              <button onClick={openKube}>⎈ {t("addKubernetes")}</button>
            </div>
          )}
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
          <button className="primary" onClick={() => run(() => api.updateSettings(s)).then((ok) => ok && onClose())}>
            {t("save")}
          </button>
        </footer>
      </div>
    </div>
  );
}

interface KubeForm {
  contexts: string[];
  context: string;
  namespaces: string;
  secrets: boolean;
  sopsSecrets: boolean;
  spc: boolean;
  protect: string;
}

function describe(c: ConnectorConfig): string {
  if (c.kind === "kubernetes") {
    const ns = (c.settings.namespaces as string[] | undefined) ?? [];
    const protect = c.settings.protect ? ` · 🔒 ${String(c.settings.protect)}` : "";
    return `${t("kindKube")} · ${String(c.settings.context ?? "")} · ${ns.length ? ns.join(", ") : t("allNamespaces")}${protect}`;
  }
  if (c.kind === "gcp-secret-manager") {
    const label = c.settings.groupByLabel ? ` · ${t("labels")}: ${String(c.settings.groupByLabel)}` : "";
    return `${t("kindGcp")} · ${String(c.settings.project ?? "")}${label}`;
  }
  return `${t("kindSops")} · ${String(c.settings.root ?? "")}`;
}
