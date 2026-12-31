import type { ConnectorConfig, Organization, SecretEntry } from "../api";
import { displayName, fullPath } from "../tree";
import { t } from "../i18n";

interface Props {
  ids: string[];
  byId: Map<string, SecretEntry>;
  connectors: ConnectorConfig[];
  organization: Organization;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onRemove?: (id: string) => void;
  empty: string;
}

/** Flat list used by the favorites and folder views. Unknown ids show as orphans. */
export function SecretList(p: Props) {
  if (!p.ids.length) return <p className="empty">{p.empty}</p>;
  return (
    <ul className="list">
      {p.ids.map((id) => {
        const e = p.byId.get(id);
        return (
          <li key={id} className={`list-row${id === p.selectedId ? " selected" : ""}`}>
            <button className="list-main" onClick={() => e && p.onSelect(id)} disabled={!e}>
              {e ? (
                <>
                  <span className="label">{displayName(e, p.organization)}</span>
                  <span className="muted small">{fullPath(e, p.connectors)}</span>
                </>
              ) : (
                <>
                  <span className="label orphan">{p.organization.aliases[id] || id}</span>
                  <span className="muted small">⚠ {t("orphan")}</span>
                </>
              )}
            </button>
            {p.onRemove && (
              <button className="icon-btn" title={t("removeFromFolder")} onClick={() => p.onRemove!(id)}>
                ✕
              </button>
            )}
          </li>
        );
      })}
    </ul>
  );
}
