import { invoke } from "@tauri-apps/api/core";

export interface Settings {
  sopsBinary: string;
  clipboardClearSecs: number;
  revealHideSecs: number;
  autoLockMinutes: number;
}

export type ConnectorKind = "sops" | "gcp-secret-manager" | "kubernetes";

export interface KubeContexts {
  contexts: string[];
  current: string | null;
}

export interface ConnectorConfig {
  id: string;
  kind: string;
  name: string;
  settings: Record<string, unknown>;
}

export interface Folder {
  id: string;
  name: string;
  parent: string | null;
  items: string[];
}

export interface Organization {
  folders: Folder[];
  favorites: string[];
  tags: Record<string, string[]>;
  aliases: Record<string, string>;
}

export interface PublicState {
  initError: string | null;
  settings: Settings;
  connectors: ConnectorConfig[];
  organization: Organization;
  sopsBinary: string | null;
  version: string;
}

export interface SecretEntry {
  id: string;
  connectorId: string;
  connectorKind: string;
  sourcePath: string[];
  keyPath: string[];
  meta: Record<string, string>;
  /** Reveal and copy ask for a native confirmation (enforced by the core). */
  confirm?: boolean;
}

export interface ConnectorIssue {
  connectorId: string;
  message: string;
}

export interface ScanResponse {
  entries: SecretEntry[];
  errors: ConnectorIssue[];
  warnings: ConnectorIssue[];
}

export const api = {
  getState: () => invoke<PublicState>("get_state"),
  addConnector: (kind: ConnectorKind, settings: Record<string, unknown>, name?: string) =>
    invoke<ConnectorConfig>("add_connector", { kind, settings, name: name ?? null }),
  removeConnector: (id: string) => invoke<void>("remove_connector", { id }),
  renameConnector: (id: string, name: string) => invoke<void>("rename_connector", { id, name }),
  updateSettings: (settings: Settings) => invoke<void>("update_settings", { settings }),
  saveOrganization: (organization: Organization) =>
    invoke<void>("save_organization", { organization }),
  scanAll: () => invoke<ScanResponse>("scan_all"),
  revealSecret: (id: string, prompt?: string) => invoke<string>("reveal_secret", { id, prompt: prompt ?? null }),
  copySecret: (id: string, prompt?: string) => invoke<number>("copy_secret", { id, prompt: prompt ?? null }),
  listKubeContexts: () => invoke<KubeContexts>("list_kube_contexts"),
};

/** The user dismissed a confirmation: nothing to report. */
export function isCancelled(e: unknown): boolean {
  return e === "cancelled";
}

export function errorMessage(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
