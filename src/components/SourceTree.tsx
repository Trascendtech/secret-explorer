import type { TreeNode } from "../tree";
import type { Organization } from "../api";

interface Props {
  nodes: TreeNode[];
  expanded: Set<string>;
  onToggle: (key: string) => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
  organization: Organization;
}

const ICON: Record<TreeNode["kind"], string> = {
  connector: "◆",
  folder: "▸",
  file: "▤",
  group: "{}",
  secret: "•",
};

const CONNECTOR_ICON: Record<string, string> = { sops: "◆", "gcp-secret-manager": "☁", kubernetes: "⎈" };

export function SourceTree(props: Props) {
  return (
    <ul className="tree" role="tree">
      {props.nodes.map((n) => (
        <Node key={n.key} node={n} depth={0} {...props} />
      ))}
    </ul>
  );
}

function Node({ node, depth, ...p }: Props & { node: TreeNode; depth: number }) {
  const isLeaf = node.kind === "secret";
  const open = p.expanded.has(node.key);
  const id = node.entry?.id;
  const selected = isLeaf && id === p.selectedId;
  const alias = id ? p.organization.aliases[id] : undefined;
  const fav = id ? p.organization.favorites.includes(id) : false;

  return (
    <li role="treeitem" aria-expanded={isLeaf ? undefined : open}>
      <button
        className={`row kind-${node.kind}${selected ? " selected" : ""}`}
        style={{ paddingLeft: 8 + depth * 14 }}
        onClick={() => (isLeaf && id ? p.onSelect(id) : p.onToggle(node.key))}
      >
        {!isLeaf && <span className="chev">{open ? "▾" : "▸"}</span>}
        <span className="icon">
          {node.kind === "connector" ? (CONNECTOR_ICON[node.connectorKind ?? ""] ?? ICON.connector) : ICON[node.kind]}
        </span>
        <span className="label">{alias ? `${alias}` : node.label}</span>
        {alias && <span className="muted"> ({node.label})</span>}
        {node.entry?.confirm && <span className="lock-badge" title="protected">🔒</span>}
        {fav && <span className="star">★</span>}
        {!isLeaf && <span className="count">{node.count}</span>}
      </button>
      {!isLeaf && open && (
        <ul role="group">
          {node.children.map((c) => (
            <Node key={c.key} node={c} depth={depth + 1} {...p} />
          ))}
        </ul>
      )}
    </li>
  );
}
