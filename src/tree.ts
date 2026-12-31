import type { ConnectorConfig, Organization, SecretEntry } from "./api";

export type NodeKind = "connector" | "folder" | "file" | "group" | "secret";

export interface TreeNode {
  key: string;
  connectorKind?: string;
  label: string;
  kind: NodeKind;
  children: TreeNode[];
  entry?: SecretEntry;
  count: number;
}

const SEP = "\u0000";

/** Builds the "by source" tree: connector › folders › file › keys. */
export function buildSourceTree(entries: SecretEntry[], connectors: ConnectorConfig[]): TreeNode[] {
  const names = new Map(connectors.map((c) => [c.id, c.name]));
  const roots: TreeNode[] = [];
  const index = new Map<string, TreeNode>();

  const child = (parent: TreeNode[], key: string, label: string, kind: NodeKind) => {
    let n = index.get(key);
    if (!n) {
      n = { key, label, kind, children: [], count: 0 };
      index.set(key, n);
      parent.push(n);
    }
    return n;
  };

  for (const e of entries) {
    let key = e.connectorId;
    let node = child(roots, key, names.get(e.connectorId) ?? e.connectorId, "connector");
    node.connectorKind = e.connectorKind;
    node.count++;
    e.sourcePath.forEach((seg, i) => {
      key += SEP + seg;
      // SOPS paths end in a file and Kubernetes paths in an object.
      const kind =
        (e.connectorKind === "sops" || e.connectorKind === "kubernetes") && i === e.sourcePath.length - 1
          ? "file"
          : "folder";
      node = child(node.children, key, seg, kind);
      node.count++;
    });
    e.keyPath.forEach((seg, i) => {
      key += SEP + "k" + seg;
      const last = i === e.keyPath.length - 1;
      node = child(node.children, key, seg, last ? "secret" : "group");
      if (last) node.entry = e;
      node.count++;
    });
  }

  const order: Record<NodeKind, number> = { connector: 0, folder: 1, file: 2, group: 3, secret: 4 };
  const sort = (nodes: TreeNode[]) => {
    nodes.sort((a, b) =>
      a.kind === "secret" || b.kind === "secret"
        ? 0 // keep the key order of the file
        : order[a.kind] - order[b.kind] || a.label.localeCompare(b.label),
    );
    nodes.forEach((n) => sort(n.children));
  };
  sort(roots);
  return roots;
}

export function allKeys(nodes: TreeNode[], out: string[] = []): string[] {
  for (const n of nodes) {
    if (n.children.length) {
      out.push(n.key);
      allKeys(n.children, out);
    }
  }
  return out;
}

export function displayName(e: SecretEntry, org: Organization): string {
  return org.aliases[e.id] || e.keyPath[e.keyPath.length - 1] || e.id;
}

export function fullPath(e: SecretEntry, connectors: ConnectorConfig[]): string {
  const name = connectors.find((c) => c.id === e.connectorId)?.name ?? e.connectorId;
  return [name, ...e.sourcePath, ...e.keyPath].join(" › ");
}

export function matches(e: SecretEntry, org: Organization, query: string): boolean {
  if (!query) return true;
  const hay = [
    ...e.sourcePath,
    ...e.keyPath,
    org.aliases[e.id] ?? "",
    ...(org.tags[e.id] ?? []),
  ]
    .join(" ")
    .toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((term) => hay.includes(term));
}
