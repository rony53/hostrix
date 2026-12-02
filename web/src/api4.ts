// Phase 4 API client: databases, DNS, FTP, SSH. Uses the same cookie session + CSRF header as api.ts.
import { getCsrf } from "./api";

export interface DBGrant { database_id: number; database: string; privileges: string[] }
export interface DBRow { id: number; name: string; size_bytes: number }
export interface DBUserRow { id: number; name: string; grants: DBGrant[] }
export interface DBList {
  databases: DBRow[]; users: DBUserRow[]; remote_hosts: string[]; privileges: string[]; prefix: string; remote_enabled: boolean;
  tables?: Record<string, number>; max_databases?: number; server?: { version: string; sql_mode: string; socket: string };
}
export interface DBDetails { charset: string; collation: string; size: number; tables: number; views: number; events: number; triggers: number; routines: number }
export interface Zone { id: number; name: string; dnssec_enabled: boolean; ds_records: string | null; status: string; status_detail: string | null }
export interface DNSRecord { id: number; name: string; type: string; content: string; ttl: number; managed_by: string }
export interface CronJob { id: number; schedule: string; command: string; enabled: boolean }
export interface FTPAcc { id: number; username: string; home_subdir: string; quota_mb: number; status: string }
export interface SSHKey { id: number; label: string; fingerprint: string; authorized: boolean }

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = getCsrf();
  const res = await fetch("/api/v1" + path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error(data.detail || data.title || res.statusText);
  return data as T;
}

function q(params: Record<string, string | number | undefined>): string {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") s.set(k, String(v));
  const out = s.toString();
  return out ? "?" + out : "";
}

export const api4 = {
  cron: (acc?: number) => request<{ jobs: CronJob[]; max_jobs: number }>("GET", "/cron-jobs" + q({ account_id: acc })),
  cronCreate: (schedule: string, command: string, acc?: number) => request<unknown>("POST", "/cron-jobs" + q({ account_id: acc }), { schedule, command }),
  cronUpdate: (id: number, b: { schedule?: string; command?: string; enabled?: boolean }) => request<unknown>("PATCH", `/cron-jobs/${id}`, b),
  cronDelete: (id: number) => request<void>("DELETE", `/cron-jobs/${id}`),
  settings: () => request<{ settings: Record<string, string> }>("GET", "/server/settings"),
  saveSettings: (settings: Record<string, string>) => request<unknown>("PUT", "/server/settings", { settings }),
  dbs: (acc?: number) => request<DBList>("GET", "/databases" + q({ account_id: acc })),
  dbCreate: (name: string, acc?: number) => request<{ database: DBRow }>("POST", "/databases" + q({ account_id: acc }), { name }),
  dbDelete: (id: number) => request<void>("DELETE", `/databases/${id}`),
  dbOp: (id: number, op: string) => request<{ output?: string }>("POST", `/databases/${id}/${op}`),
  dbDetails: (id: number) => request<{ details: DBDetails }>("GET", `/databases/${id}`),
  dbExport: (id: number, format: "sql" | "gz" = "gz") => request<{ path: string; note: string }>("POST", `/databases/${id}/export?format=${format}`),
  dbImport: (id: number, path: string) => request<{ result: string }>("POST", `/databases/${id}/import`, { path }),
  dbUserCreate: (name: string, password: string, acc?: number) => request<{ user: DBUserRow }>("POST", "/db-users" + q({ account_id: acc }), { name, password }),
  dbUserPassword: (id: number, password: string) => request<void>("PATCH", `/db-users/${id}`, { password }),
  dbUserDelete: (id: number) => request<void>("DELETE", `/db-users/${id}`),
  dbGrants: (id: number, grants: { database_id: number; privileges: string[] }[]) => request<unknown>("PUT", `/db-users/${id}/grants`, { grants }),
  remoteAdd: (cidr: string, acc?: number) => request<{ warning?: string }>("POST", "/db-remote-hosts" + q({ account_id: acc }), { cidr }),
  remoteDel: (cidr: string, acc?: number) => request<void>("DELETE", "/db-remote-hosts" + q({ cidr, account_id: acc })),
  sso: (acc?: number) => request<{ url: string; token: string; expires_in: number }>("POST", "/databases/sso" + q({ account_id: acc })),
  zones: (acc?: number) => request<{ zones: Zone[]; enabled: boolean; nameservers: string[]; types: string[] }>("GET", "/dns/zones" + q({ account_id: acc })),
  records: (zid: number) => request<{ zone: Zone; records: DNSRecord[] }>("GET", `/dns/zones/${zid}/records`),
  recordSave: (zid: number, rid: number | null, b: { name: string; type: string; content: string; ttl: number }) =>
    rid ? request<unknown>("PUT", `/dns/zones/${zid}/records/${rid}`, b) : request<unknown>("POST", `/dns/zones/${zid}/records`, b),
  recordDelete: (zid: number, rid: number) => request<void>("DELETE", `/dns/zones/${zid}/records/${rid}`),
  dnssec: (zid: number, enabled: boolean) => request<{ ds: string[] }>("POST", `/dns/zones/${zid}/dnssec`, { enabled }),
  zoneSync: (zid: number) => request<unknown>("POST", `/dns/zones/${zid}/sync`),
  ftp: (acc?: number) => request<{ accounts: FTPAcc[]; prefix: string; connection: Record<string, string | number> }>("GET", "/ftp-accounts" + q({ account_id: acc })),
  ftpCreate: (b: { name: string; password: string; home_subdir?: string; quota_mb?: number }, acc?: number) => request<unknown>("POST", "/ftp-accounts" + q({ account_id: acc }), b),
  ftpPatch: (id: number, b: Record<string, unknown>) => request<unknown>("PATCH", `/ftp-accounts/${id}`, b),
  ftpDelete: (id: number) => request<void>("DELETE", `/ftp-accounts/${id}`),
  ssh: (acc?: number) => request<{ keys: SSHKey[]; shell: string; shell_allowed: boolean; connection: Record<string, string | number> }>("GET", "/ssh-keys" + q({ account_id: acc })),
  sshAdd: (label: string, public_key: string, acc?: number) => request<unknown>("POST", "/ssh-keys" + q({ account_id: acc }), { label, public_key }),
  sshGenerate: (label: string, acc?: number) => request<{ private_key: string; note: string }>("POST", "/ssh-keys/generate" + q({ account_id: acc }), { label }),
  sshToggle: (id: number, authorized: boolean) => request<unknown>("PATCH", `/ssh-keys/${id}`, { authorized }),
  sshDelete: (id: number) => request<void>("DELETE", `/ssh-keys/${id}`),
  shellSet: (accountId: number, mode: string) => request<unknown>("PATCH", `/accounts/${accountId}/shell`, { mode }),
};
