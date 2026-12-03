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
export interface NodeApp { id: number; name: string; app_root: string; startup_file: string; port: number; domain_id: number | null; status: string; state: string; env_keys: string[] }
export interface AppInput { name?: string; app_root?: string; startup_file?: string; domain_id?: number; env?: Record<string, string> }
export interface GitDeploy { id: number; repo: string; branch: string; dir: string; auto_deploy: boolean; public_key: string; status: string; running?: boolean; commit: string; output: string; deployed_at: string | null }
export interface GitDetail { deployment: GitDeploy; webhook_secret: string; webhook_path: string }
export interface Backup { id: number; kind: string; scope: string; dir: string; size_bytes: number; status: string; error: string | null; started_at: string }
export interface BackupSchedule { frequency: string; keep: number; files: boolean; databases: boolean }
export interface CronJob { id: number; schedule: string; command: string; enabled: boolean }
export interface FTPAcc { id: number; username: string; home_subdir: string; quota_mb: number; status: string }
export interface Mailbox { id: number; address: string; quota_mb: number; status: string }
export interface MailDomain { id: number; name: string; enabled: boolean; dns_hosted_here: boolean; records?: { name: string; type: string; content: string }[] }
export interface MailOverview { available: boolean; domains: MailDomain[]; mailboxes: Mailbox[]; connection: Record<string, string | number>; webmail: { available: boolean; url: string; one_click: boolean } }
export interface ServerNamesInfo { hostname: string; ns1: string; ns2: string; ip: string; ip6: string; dns_enabled: boolean; warnings: string[] }
export interface ServerCertInfo { hostname: string; mail_host: string; email: string; auto_renew: boolean; error: string; certificate: { names: string[] | null; issuer: string; not_after: string; self_signed: boolean; covers_names: boolean } | null }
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
  mail: (acc?: number) => request<MailOverview>("GET", "/mail" + q({ account_id: acc })),
  mailDomainOn: (id: number) => request<{ warnings: string[] }>("POST", `/mail/domains/${id}`),
  mailDomainOff: (id: number) => request<void>("DELETE", `/mail/domains/${id}`),
  mailboxCreate: (b: { domain_id: number; local_part: string; password: string; quota_mb: number }) => request<unknown>("POST", "/mail/mailboxes", b),
  mailboxPatch: (id: number, b: { password?: string; quota_mb?: number; status?: string }) => request<unknown>("PATCH", `/mail/mailboxes/${id}`, b),
  mailboxDelete: (id: number) => request<void>("DELETE", `/mail/mailboxes/${id}`),
  mailboxWebmail: (id: number) => request<{ url: string; token: string; expires_in: number }>("POST", `/mail/mailboxes/${id}/webmail`),
  gitList: (acc?: number) => request<{ deployments: GitDeploy[] }>("GET", "/git" + q({ account_id: acc })),
  gitCreate: (b: { repo: string; branch: string; dir: string }, acc?: number) => request<{ deployment: GitDeploy }>("POST", "/git" + q({ account_id: acc }), b),
  gitGet: (id: number) => request<GitDetail>("GET", `/git/${id}`),
  gitUpdate: (id: number, b: { branch?: string; auto_deploy?: boolean }) => request<unknown>("PATCH", `/git/${id}`, b),
  gitDelete: (id: number) => request<void>("DELETE", `/git/${id}`),
  gitDeploy: (id: number) => request<{ deployment: GitDeploy }>("POST", `/git/${id}/deploy`),
  apps: (acc?: number) => request<{ apps: NodeApp[]; max_apps: number }>("GET", "/apps" + q({ account_id: acc })),
  appCreate: (b: AppInput, acc?: number) => request<unknown>("POST", "/apps" + q({ account_id: acc }), b),
  appUpdate: (id: number, b: AppInput) => request<unknown>("PATCH", `/apps/${id}`, b),
  appDelete: (id: number) => request<void>("DELETE", `/apps/${id}`),
  appAction: (id: number, op: "start" | "stop" | "restart" | "install" | "logs") => request<{ output?: string }>("POST", `/apps/${id}/${op}`),
  backups: (acc?: number) => request<{ backups: Backup[]; schedule: BackupSchedule }>("GET", "/backups" + q({ account_id: acc })),
  backupCreate: (files: boolean, databases: boolean, acc?: number) => request<unknown>("POST", "/backups" + q({ account_id: acc }), { files, databases }),
  backupRestore: (id: number, files: boolean, databases: boolean) => request<{ restored: string[] | null; skipped: string[] | null }>("POST", `/backups/${id}/restore`, { files, databases }),
  backupDelete: (id: number) => request<void>("DELETE", `/backups/${id}`),
  backupSchedule: (s: BackupSchedule, acc?: number) => request<unknown>("PUT", "/backups/schedule" + q({ account_id: acc }), { frequency: s.frequency, keep: s.keep, files: s.files, databases: s.databases }),
  cron: (acc?: number) => request<{ jobs: CronJob[]; max_jobs: number }>("GET", "/cron-jobs" + q({ account_id: acc })),
  cronCreate: (schedule: string, command: string, acc?: number) => request<unknown>("POST", "/cron-jobs" + q({ account_id: acc }), { schedule, command }),
  cronUpdate: (id: number, b: { schedule?: string; command?: string; enabled?: boolean }) => request<unknown>("PATCH", `/cron-jobs/${id}`, b),
  cronDelete: (id: number) => request<void>("DELETE", `/cron-jobs/${id}`),
  serverNames: () => request<ServerNamesInfo>("GET", "/server/names"),
  saveServerNames: (b: { hostname: string; ns1: string; ns2: string }) => request<ServerNamesInfo>("PUT", "/server/names", b),
  serverCert: () => request<ServerCertInfo>("GET", "/server/certificate"),
  issueServerCert: (email: string) => request<ServerCertInfo>("POST", "/server/certificate", { email }),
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
