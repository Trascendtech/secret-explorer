import { useEffect, useState } from "react";
import { api, errorMessage, isCancelled, type ConnectorConfig, type Organization, type SecretEntry, type Settings } from "../api";
import { displayName } from "../tree";
import { t, type Key } from "../i18n";

interface Props {
  entry: SecretEntry;
  connectors: ConnectorConfig[];
  organization: Organization;
  settings: Settings;
  onOrganizationChange: (org: Organization) => void;
  onError: (msg: string) => void;
  onInfo: (msg: string) => void;
}

export function DetailPanel({ entry, connectors, organization: org, settings, ...p }: Props) {
  const [value, setValue] = useState<string | null>(null);
  const [left, setLeft] = useState(0);
  const [busy, setBusy] = useState(false);
  const [tagsDraft, setTagsDraft] = useState("");

  // Never keep a revealed value when the selection changes.
  useEffect(() => {
    setValue(null);
    setTagsDraft((org.tags[entry.id] ?? []).join(", "));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entry.id]);

  useEffect(() => {
    if (value === null) return;
    if (left <= 0) {
      setValue(null);
      return;
    }
    const h = setTimeout(() => setLeft((s) => s - 1), 1000);
    return () => clearTimeout(h);
  }, [value, left]);

  const reveal = async () => {
    setBusy(true);
    try {
      setValue(await api.revealSecret(entry.id, t("confirmProtected")));
      setLeft(settings.revealHideSecs || 20);
    } catch (e) {
      if (!isCancelled(e)) p.onError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    setBusy(true);
    try {
      const secs = await api.copySecret(entry.id, t("confirmProtected"));
      p.onInfo(t("copied", { s: secs }));
    } catch (e) {
      if (!isCancelled(e)) p.onError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const update = (fn: (o: Organization) => Organization) => p.onOrganizationChange(fn(structuredClone(org)));
  const isFav = org.favorites.includes(entry.id);
  const connector = connectors.find((c) => c.id === entry.connectorId);

  return (
    <div className="detail">
      <h2>{displayName(entry, org)}</h2>
      <p className="breadcrumb">
        {[connector?.name ?? entry.connectorId, ...entry.sourcePath, ...entry.keyPath].map((s, i) => (
          <span key={i}>{s}</span>
        ))}
      </p>

      {entry.confirm && <p className="protected-note small">🔒 {t("protectedNote")}</p>}

      <div className="value-box">
        <code className={value === null ? "masked" : "revealed"}>{value ?? "••••••••••••"}</code>
        <div className="value-actions">
          {value === null ? (
            <button onClick={reveal} disabled={busy}>
              {t("reveal")}
            </button>
          ) : (
            <button onClick={() => setValue(null)}>{t("hide")}</button>
          )}
          <button className="primary" onClick={copy} disabled={busy}>
            {t("copy")}
          </button>
        </div>
        {value !== null && <p className="muted small">{t("hidesIn", { s: left })}</p>}
      </div>

      <dl className="meta">
        {META_FIELDS.filter(([k]) => entry.meta[k]).map(([k, label, kind]) => (
          <MetaRow key={k} label={t(label)} value={entry.meta[k]} kind={kind} />
        ))}
      </dl>

      <h3>{t("organize")}</h3>
      <label className="check">
        <input
          type="checkbox"
          checked={isFav}
          onChange={() =>
            update((o) => {
              o.favorites = isFav ? o.favorites.filter((f) => f !== entry.id) : [...o.favorites, entry.id];
              return o;
            })
          }
        />
        ★ {t("favorite")}
      </label>

      <label className="field">
        <span>{t("alias")}</span>
        <input
          defaultValue={org.aliases[entry.id] ?? ""}
          key={"alias" + entry.id}
          placeholder={t("aliasPlaceholder")}
          onBlur={(ev) =>
            update((o) => {
              const v = ev.target.value.trim();
              if (v) o.aliases[entry.id] = v;
              else delete o.aliases[entry.id];
              return o;
            })
          }
        />
      </label>

      <label className="field">
        <span>{t("tags")}</span>
        <input
          value={tagsDraft}
          placeholder={t("tagsPlaceholder")}
          onChange={(ev) => setTagsDraft(ev.target.value)}
          onBlur={() =>
            update((o) => {
              const tags = [...new Set(tagsDraft.split(",").map((s) => s.trim()).filter(Boolean))];
              if (tags.length) o.tags[entry.id] = tags;
              else delete o.tags[entry.id];
              return o;
            })
          }
        />
      </label>

      {org.folders.length > 0 && (
        <fieldset className="folders">
          <legend>{t("folders")}</legend>
          {org.folders.map((f) => {
            const inFolder = f.items.includes(entry.id);
            return (
              <label key={f.id} className="check">
                <input
                  type="checkbox"
                  checked={inFolder}
                  onChange={() =>
                    update((o) => {
                      const target = o.folders.find((x) => x.id === f.id)!;
                      target.items = inFolder
                        ? target.items.filter((i) => i !== entry.id)
                        : [...target.items, entry.id];
                      return o;
                    })
                  }
                />
                {folderPath(org, f.id)}
              </label>
            );
          })}
        </fieldset>
      )}
    </div>
  );
}

type MetaKind = "text" | "date" | "multiline";

/** Metadata keys connectors may return, in display order. Unknown keys are ignored. */
const META_FIELDS: [string, Key, MetaKind][] = [
  ["namespace", "namespace", "text"],
  ["object", "object", "text"],
  ["secretType", "secretType", "text"],
  ["origin", "origin", "text"],
  ["generates", "generates", "text"],
  ["syncedTo", "syncedTo", "multiline"],
  ["provider", "provider", "text"],
  ["managedBy", "managedBy", "text"],
  ["file", "file", "text"],
  ["embeddedIn", "embeddedIn", "text"],
  ["format", "format", "text"],
  ["resource", "resource", "text"],
  ["labels", "labels", "multiline"],
  ["encryption", "encryption", "multiline"],
  ["created", "created", "date"],
  ["lastModified", "lastModified", "date"],
  ["nextRotation", "nextRotation", "date"],
];

function MetaRow({ label, value, kind }: { label: string; value: string; kind: MetaKind }) {
  const date = kind === "date" ? new Date(value) : null;
  return (
    <>
      <dt>{label}</dt>
      <dd className={kind === "multiline" ? "pre" : undefined}>
        {date && !isNaN(date.getTime()) ? date.toLocaleString() : value}
      </dd>
    </>
  );
}

function folderPath(org: Organization, id: string): string {
  const parts: string[] = [];
  let cur = org.folders.find((f) => f.id === id);
  while (cur) {
    parts.unshift(cur.name);
    cur = cur.parent ? org.folders.find((f) => f.id === cur!.parent) : undefined;
  }
  return parts.join(" / ");
}
