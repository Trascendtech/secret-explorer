import { useState, type ReactNode } from "react";
import { confirm } from "@tauri-apps/plugin-dialog";
import type { Folder, Organization } from "../api";
import { t } from "../i18n";

interface Props {
  organization: Organization;
  selectedFolder: string | null;
  onSelectFolder: (id: string) => void;
  onChange: (org: Organization) => void;
}

type Editing = { mode: "new"; parent: string | null } | { mode: "rename"; id: string } | null;

export function OrgSidebar({ organization: org, selectedFolder, onSelectFolder, onChange }: Props) {
  const [editing, setEditing] = useState<Editing>(null);

  const commit = (name: string) => {
    const clean = name.trim();
    const ed = editing;
    setEditing(null);
    if (!clean || !ed) return;
    const next = structuredClone(org);
    if (ed.mode === "new") {
      const id = crypto.randomUUID().slice(0, 8);
      next.folders.push({ id, name: clean, parent: ed.parent, items: [] });
      onChange(next);
      onSelectFolder(id);
    } else {
      next.folders.find((f) => f.id === ed.id)!.name = clean;
      onChange(next);
    }
  };

  const remove = async (f: Folder) => {
    if (!(await confirm(t("confirmDeleteFolder", { name: f.name }), { kind: "warning" }))) return;
    const doomed = new Set([f.id]);
    let grew = true;
    while (grew) {
      grew = false;
      for (const x of org.folders) {
        if (x.parent && doomed.has(x.parent) && !doomed.has(x.id)) {
          doomed.add(x.id);
          grew = true;
        }
      }
    }
    onChange({ ...org, folders: org.folders.filter((x) => !doomed.has(x.id)) });
  };

  const input = (initial: string, depth: number) => (
    <input
      className="inline-input"
      style={{ marginLeft: 8 + depth * 14 }}
      autoFocus
      defaultValue={initial}
      placeholder={t("folderName")}
      onBlur={(e) => commit(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === "Enter") commit(e.currentTarget.value);
        if (e.key === "Escape") setEditing(null);
      }}
    />
  );

  const render = (parent: string | null, depth: number): ReactNode => {
    const children = org.folders.filter((f) => (f.parent ?? null) === parent);
    return (
      <>
        {children.map((f) => (
          <div key={f.id}>
            {editing?.mode === "rename" && editing.id === f.id ? (
              input(f.name, depth)
            ) : (
              <div className={`folder-row${selectedFolder === f.id ? " selected" : ""}`}>
                <button
                  className="folder-name"
                  style={{ paddingLeft: 8 + depth * 14 }}
                  onClick={() => onSelectFolder(f.id)}
                >
                  ▸ {f.name} <span className="count">{f.items.length}</span>
                </button>
                <span className="folder-actions">
                  <button className="icon-btn" title={t("newSubfolder")} onClick={() => setEditing({ mode: "new", parent: f.id })}>
                    +
                  </button>
                  <button className="icon-btn" title={t("rename")} onClick={() => setEditing({ mode: "rename", id: f.id })}>
                    ✎
                  </button>
                  <button className="icon-btn" title={t("delete")} onClick={() => remove(f)}>
                    ✕
                  </button>
                </span>
              </div>
            )}
            {render(f.id, depth + 1)}
          </div>
        ))}
        {editing?.mode === "new" && editing.parent === parent && input("", depth)}
      </>
    );
  };

  return (
    <div className="org-sidebar">
      {org.folders.length === 0 && !editing && <p className="muted small pad">{t("noFolders")}</p>}
      {render(null, 0)}
      <button className="link-btn" onClick={() => setEditing({ mode: "new", parent: null })}>
        + {t("newFolder")}
      </button>
    </div>
  );
}
