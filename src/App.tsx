import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage, type Organization, type PublicState, type ScanResponse } from "./api";
import { allKeys, buildSourceTree, matches } from "./tree";
import { SourceTree } from "./components/SourceTree";
import { SecretList } from "./components/SecretList";
import { DetailPanel } from "./components/DetailPanel";
import { OrgSidebar } from "./components/OrgSidebar";
import { SettingsDialog } from "./components/SettingsDialog";
import { t } from "./i18n";
import "./App.css";

type View = "source" | "org" | "favorites";
type Toast = { kind: "error" | "info"; text: string } | null;

export default function App() {
  const [state, setState] = useState<PublicState | null>(null);
  const [scan, setScan] = useState<ScanResponse>({ entries: [], errors: [], warnings: [] });
  const [scanning, setScanning] = useState(false);
  const [view, setView] = useState<View>("source");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedFolder, setSelectedFolder] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [showSettings, setShowSettings] = useState(false);
  const [locked, setLocked] = useState(false);
  const [toast, setToast] = useState<Toast>(null);

  const notify = useCallback((kind: "error" | "info", text: string) => setToast({ kind, text }), []);
  useEffect(() => {
    if (!toast) return;
    const h = setTimeout(() => setToast(null), toast.kind === "error" ? 8000 : 4000);
    return () => clearTimeout(h);
  }, [toast]);

  const rescan = useCallback(async () => {
    setScanning(true);
    try {
      const r = await api.scanAll();
      setScan(r);
      setExpanded((prev) => (prev.size ? prev : new Set(r.entries.map((e) => e.connectorId))));
    } catch (e) {
      notify("error", errorMessage(e));
    } finally {
      setScanning(false);
    }
  }, [notify]);

  const reload = useCallback(async () => {
    const s = await api.getState();
    setState(s);
    return s;
  }, []);

  useEffect(() => {
    reload().then((s) => {
      if (!s.initError) rescan();
    });
  }, [reload, rescan]);

  // Auto-lock after inactivity: hides everything that was revealed.
  const lastActivity = useRef(Date.now());
  useEffect(() => {
    const bump = () => (lastActivity.current = Date.now());
    const events = ["mousemove", "keydown", "mousedown", "wheel"];
    events.forEach((e) => window.addEventListener(e, bump, { passive: true }));
    const h = setInterval(() => {
      const mins = state?.settings.autoLockMinutes ?? 5;
      if (mins > 0 && Date.now() - lastActivity.current > mins * 60_000) setLocked(true);
    }, 5000);
    return () => {
      events.forEach((e) => window.removeEventListener(e, bump));
      clearInterval(h);
    };
  }, [state?.settings.autoLockMinutes]);

  const org = state?.organization;
  const saveOrg = useCallback(
    async (next: Organization) => {
      setState((s) => (s ? { ...s, organization: next } : s));
      try {
        await api.saveOrganization(next);
      } catch (e) {
        notify("error", errorMessage(e));
      }
    },
    [notify],
  );

  const byId = useMemo(() => new Map(scan.entries.map((e) => [e.id, e])), [scan.entries]);
  const filtered = useMemo(
    () => (org ? scan.entries.filter((e) => matches(e, org, query)) : []),
    [scan.entries, org, query],
  );
  const tree = useMemo(
    () => (state ? buildSourceTree(filtered, state.connectors) : []),
    [filtered, state],
  );
  const effectiveExpanded = useMemo(
    () => (query && filtered.length <= 400 ? new Set(allKeys(tree)) : expanded),
    [query, filtered.length, tree, expanded],
  );

  if (!state || !org) return <div className="splash">Secret Explorer</div>;

  if (state.initError) {
    return (
      <div className="splash">
        <h1>{t("storeError")}</h1>
        <p className="error">{state.initError}</p>
      </div>
    );
  }

  if (locked) {
    return (
      <div className="splash">
        <div className="lock-icon">🔒</div>
        <h1>{t("locked")}</h1>
        <button
          className="primary"
          autoFocus
          onClick={() => {
            lastActivity.current = Date.now();
            setLocked(false);
          }}
        >
          {t("unlock")}
        </button>
      </div>
    );
  }

  const visible = (ids: string[]) =>
    ids.filter((id) => {
      const e = byId.get(id);
      return e ? matches(e, org, query) : !query;
    });
  const selected = selectedId ? byId.get(selectedId) : undefined;
  const folder = org.folders.find((f) => f.id === selectedFolder);

  return (
    <div className="app">
      <header className="topbar">
        <strong className="brand">Secret Explorer</strong>
        <input
          className="search"
          type="search"
          placeholder={t("search")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="muted small">
          {scanning ? t("scanning") : t("secretsCount", { n: scan.entries.length })}
          {scan.warnings.length > 0 && (
            <span title={scan.warnings.map((w) => w.message).join("\n")}>
              {" · ⚠ "}
              {t("warnings", { n: scan.warnings.length })}
            </span>
          )}
        </span>
        <span className="spacer" />
        <button onClick={rescan} disabled={scanning}>
          ⟳ {t("refresh")}
        </button>
        <button onClick={() => setLocked(true)}>🔒 {t("lock")}</button>
        <button onClick={() => setShowSettings(true)}>⚙ {t("settings")}</button>
      </header>

      <aside className="sidebar">
        <nav className="views">
          {(["source", "org", "favorites"] as View[]).map((v) => (
            <button key={v} className={view === v ? "active" : ""} onClick={() => setView(v)}>
              {v === "source" ? t("viewSource") : v === "org" ? t("viewOrg") : `★ ${t("viewFavorites")}`}
            </button>
          ))}
        </nav>
        {view === "org" && (
          <OrgSidebar
            organization={org}
            selectedFolder={selectedFolder}
            onSelectFolder={setSelectedFolder}
            onChange={saveOrg}
          />
        )}
        {scan.errors.length > 0 && (
          <div className="sidebar-errors">
            {scan.errors.map((e) => (
              <p key={e.connectorId} className="error small">
                {state.connectors.find((c) => c.id === e.connectorId)?.name}: {e.message}
              </p>
            ))}
          </div>
        )}
      </aside>

      <main className="content">
        {state.connectors.length === 0 ? (
          <div className="empty-state">
            <h2>{t("noSources")}</h2>
            <p className="muted">{t("noSourcesHint")}</p>
            <button className="primary" onClick={() => setShowSettings(true)}>
              + {t("addSopsFolder")}
            </button>
          </div>
        ) : view === "source" ? (
          tree.length ? (
            <SourceTree
              nodes={tree}
              expanded={effectiveExpanded}
              onToggle={(k) =>
                setExpanded((prev) => {
                  const next = new Set(query ? effectiveExpanded : prev);
                  if (next.has(k)) next.delete(k);
                  else next.add(k);
                  return next;
                })
              }
              selectedId={selectedId}
              onSelect={setSelectedId}
              organization={org}
            />
          ) : (
            <p className="empty">{scanning ? t("scanning") : t("noResults")}</p>
          )
        ) : view === "favorites" ? (
          <SecretList
            ids={visible(org.favorites)}
            byId={byId}
            connectors={state.connectors}
            organization={org}
            selectedId={selectedId}
            onSelect={setSelectedId}
            empty={t("noResults")}
          />
        ) : folder ? (
          <SecretList
            ids={visible(folder.items)}
            byId={byId}
            connectors={state.connectors}
            organization={org}
            selectedId={selectedId}
            onSelect={setSelectedId}
            onRemove={(id) =>
              saveOrg({
                ...org,
                folders: org.folders.map((f) =>
                  f.id === folder.id ? { ...f, items: f.items.filter((i) => i !== id) } : f,
                ),
              })
            }
            empty={t("emptyFolder")}
          />
        ) : (
          <p className="empty">{t("noFolders")}</p>
        )}
      </main>

      <section className="detail-pane">
        {selected ? (
          <DetailPanel
            entry={selected}
            connectors={state.connectors}
            organization={org}
            settings={state.settings}
            onOrganizationChange={saveOrg}
            onError={(m) => notify("error", m)}
            onInfo={(m) => notify("info", m)}
          />
        ) : (
          <p className="empty">{t("selectSecret")}</p>
        )}
      </section>

      {showSettings && (
        <SettingsDialog
          state={state}
          errors={scan.errors}
          onClose={() => setShowSettings(false)}
          onChanged={() => reload().then(rescan)}
          onError={(m) => notify("error", m)}
        />
      )}

      {toast && (
        <div className={`toast ${toast.kind}`} role="status" onClick={() => setToast(null)}>
          {toast.text}
        </div>
      )}
    </div>
  );
}
