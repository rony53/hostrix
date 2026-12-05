// Thin typed client for the Hostrix REST API (cookie session + CSRF header).
export interface User {
  id: number; username: string; email: string; role: "admin" | "reseller" | "user";
  parent_id: number | null; package_id: number | null; status: string; suspend_reason: string | null;
  linux_user: string | null; uid: number | null; totp_enabled: boolean; last_login_at: string | null; created_at: string;
}
export interface Pkg {
  id: number; name: string; disk_mb: number; bandwidth_mb: number; max_domains: number; memory_mb: number; cpu_percent: number;
  inodes: number; max_databases: number; max_mailboxes: number; isolation: string;
  max_subdomains: number; max_aliases: number; max_ftp: number; max_cron: number; max_apps: number;
}
// Limits of the signed-in customer's own package; 0 means unlimited.
export interface PlanLimits {
  name: string; disk_mb: number; memory_mb: number; cpu_percent: number; max_domains: number; max_subdomains: number;
  max_aliases: number; max_databases: number; max_ftp: number;
}
export interface UpdateInfo {
  current: string; latest: string; notes: string; available: boolean; configured: boolean; problem: string;
  last: { state: "running" | "success" | "failed"; from: string; to: string; message: string; time: string } | null;
}
export interface PhpPolicy { defaults: Record<string, string>; limits: Record<string, string>; caps: Record<string, string> }
export interface Stats {
  hostname: string; num_cpu: number; cpu_percent: number; load: [number, number, number];
  mem_total: number; mem_used: number; swap_total: number; swap_used: number; disk_total: number; disk_used: number;
  net_rx_bytes: number; net_tx_bytes: number; uptime_secs: number;
}
export interface Service { name: string; unit: string; active: string }

export interface Cert { type: string; status: string; not_after: string; sans: string[]; auto_renew: boolean; last_error: string | null }
export interface Domain {
  id: number; name: string; type: "primary" | "addon" | "subdomain" | "alias"; parent_id: number | null; docroot: string;
  php_version: string | null; force_https: boolean; www_mode: string; hotlink_enabled: boolean; hotlink_allowed: string;
  hotlink_extensions: string; status: string; status_detail: string | null; aliases: string[]; certificate: Cert | null;
}
export interface Redirect { id: number; source_path: string; target_url: string; code: number; keep_path: boolean }
export interface ProtectedDir { id: number; path: string; realm: string; users: { id: number; username: string }[] }
export interface FSEntry { name: string; type: "file" | "dir" | "link" | "other"; size: number; mode: number; mtime: number; target?: string }
export interface TrashItem { id: string; original: string; deleted: number; size: number; type: string }

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public adminPort?: string) { super(message); }
}

let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };
export const getCsrf = () => csrf;

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  const res = await fetch("/api/v1" + path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new ApiError(res.status, data.code ?? "error", data.detail || data.title || res.statusText, data.admin_port);
  return data as T;
}

export interface PhpItem { version: string; installed: boolean; state: "" | "queued" | "installing" | "failed"; message?: string }
export interface PhpCatalog { supported: boolean; repo_added: boolean; items: PhpItem[]; installed: string[]; default: string }

export interface MailServer { installed: boolean; supported: boolean; state: "" | "queued" | "installing" | "failed" | "done"; message?: string; features?: boolean; upgrade_state?: "" | "queued" | "installing" | "failed" | "done"; upgrade_message?: string }

export const api = {
  login: (username: string, password: string, totp?: string) =>
    request<{ user: User; csrf_token: string }>("POST", "/auth/login", { username, password, ...(totp ? { totp } : {}) }),
  logout: () => request<void>("POST", "/auth/logout"),
  me: () => request<{ user: User; csrf_token: string; package?: PlanLimits }>("GET", "/auth/me"),
  changePassword: (current: string, next: string) => request<unknown>("POST", "/auth/password", { current, new: next }),
  totpEnroll: () => request<{ secret: string; otpauth_url: string }>("POST", "/auth/totp/enroll"),
  totpVerify: (code: string) => request<{ recovery_codes: string[] }>("POST", "/auth/totp/verify", { code }),
  totpDisable: (password: string) => request<unknown>("POST", "/auth/totp/disable", { password }),
  updateCheck: () => request<UpdateInfo>("GET", "/server/update"),
  updateApply: (version: string, password: string) => request<unknown>("POST", "/server/update", { version, password }),
  phpCatalog: () => request<PhpCatalog>("GET", "/server/php"),
  phpInstall: (version: string, password: string, accept_repository: boolean) => request<unknown>("POST", "/server/php/install", { version, password, accept_repository }),
  phpSetDefault: (version: string) => request<unknown>("PUT", "/server/php/default", { version }),
  mailServer: () => request<MailServer>("GET", "/server/mail"),
  mailInstall: (host: string, password: string) => request<unknown>("POST", "/server/mail/install", { host, password }),
  webmailServer: () => request<MailServer>("GET", "/server/webmail"),
  webmailInstall: (password: string) => request<unknown>("POST", "/server/webmail/install", { password }),
  stats: () => request<Stats>("GET", "/server/stats"),
  services: () => request<{ services: Service[] }>("GET", "/server/services"),
  serviceOp: (name: string, op: string) => request<unknown>("POST", `/server/services/${name}/${op}`),
  accounts: () => request<{ accounts: User[] }>("GET", "/accounts?limit=500"),
  createAccount: (b: { username: string; email: string; password: string; role: string; package_id?: number; domain?: string; reseller_package_id?: number }) =>
    request<{ account: User; domain?: Domain; warnings?: string[] }>("POST", "/accounts", b),
  suspend: (id: number, reason: string) => request<unknown>("POST", `/accounts/${id}/suspend`, { reason }),
  setPackage: (id: number, package_id: number) => request<{ account: User; warnings?: string[] }>("PATCH", `/accounts/${id}`, { package_id }),
  resetPassword: (id: number, password: string, disable_2fa: boolean) => request<void>("POST", `/accounts/${id}/password`, { password, disable_2fa }),
  unsuspend: (id: number) => request<unknown>("POST", `/accounts/${id}/unsuspend`),
  deleteAccount: (id: number) => request<void>("DELETE", `/accounts/${id}`),
  packages: () => request<{ packages: Pkg[] }>("GET", "/packages"),
  createPackage: (b: Partial<Pkg>) => request<{ package: Pkg }>("POST", "/packages", b),
  updatePackage: (id: number, b: Partial<Pkg>) => request<{ package: Pkg }>("PUT", `/packages/${id}`, b),
  deletePackage: (id: number) => request<void>("DELETE", `/packages/${id}`),

  // ---- web hosting ----
  phpVersions: () => request<{ versions: string[]; default: string; editable_settings: string[] }>("GET", "/php/versions"),
  domains: (acc?: number) => request<{ domains: Domain[] }>("GET", "/domains" + q({ account_id: acc })),
  createDomain: (b: { name: string; type: string; parent_id?: number; php_version?: string }, acc?: number) =>
    request<{ domain: Domain; warnings?: string[] }>("POST", "/domains" + q({ account_id: acc }), b),
  patchDomain: (id: number, b: Record<string, unknown>) => request<{ domain: Domain }>("PATCH", `/domains/${id}`, b),
  deleteDomain: (id: number) => request<void>("DELETE", `/domains/${id}`),
  syncDomain: (id: number) => request<{ domain: Domain }>("POST", `/domains/${id}/sync`),
  fixPermissions: (id: number) => request<unknown>("POST", `/domains/${id}/fix-permissions`),
  redirects: (id: number) => request<{ redirects: Redirect[] }>("GET", `/domains/${id}/redirects`),
  addRedirect: (id: number, b: { path: string; target: string; code: number; keep_path: boolean }) => request<{ id: number }>("POST", `/domains/${id}/redirects`, b),
  deleteRedirect: (id: number, rid: number) => request<void>("DELETE", `/domains/${id}/redirects/${rid}`),
  phpPolicy: () => request<PhpPolicy>("GET", "/php/settings"),
  savePhpPolicy: (defaults: Record<string, string>, limits: Record<string, string>) => request<{ applied: number; failed: string[] }>("PUT", "/server/php-settings", { defaults, limits }),
  phpSettings: (id: number) => request<{ settings: Record<string, string>; editable: string[] }>("GET", `/domains/${id}/php`),
  savePhpSettings: (id: number, settings: Record<string, string>) => request<unknown>("PUT", `/domains/${id}/php`, { settings }),
  errorPages: (id: number) => request<{ error_pages: { code: number; path: string }[] }>("GET", `/domains/${id}/error-pages`),
  setErrorPage: (id: number, code: number, path: string) => request<unknown>("PUT", `/domains/${id}/error-pages`, { code, path }),
  deleteErrorPage: (id: number, code: number) => request<void>("DELETE", `/domains/${id}/error-pages/${code}`),
  protectedDirs: (id: number) => request<{ protected_dirs: ProtectedDir[] }>("GET", `/domains/${id}/protected-dirs`),
  addProtectedDir: (id: number, path: string, realm: string) => request<{ id: number }>("POST", `/domains/${id}/protected-dirs`, { path, realm }),
  deleteProtectedDir: (id: number, pid: number) => request<void>("DELETE", `/domains/${id}/protected-dirs/${pid}`),
  addProtectedUser: (id: number, pid: number, username: string, password: string) => request<void>("POST", `/domains/${id}/protected-dirs/${pid}/users`, { username, password }),
  deleteProtectedUser: (id: number, pid: number, uid: number) => request<void>("DELETE", `/domains/${id}/protected-dirs/${pid}/users/${uid}`),
  issueCert: (id: number) => request<{ domain: Domain }>("POST", `/domains/${id}/certificate/issue`),
  uploadCert: (id: number, cert_pem: string, key_pem: string) => request<{ domain: Domain }>("POST", `/domains/${id}/certificate/upload`, { cert_pem, key_pem }),
  selfSignedCert: (id: number) => request<{ domain: Domain }>("POST", `/domains/${id}/certificate/self-signed`),
  deleteCert: (id: number) => request<void>("DELETE", `/domains/${id}/certificate`),
  setAutoRenew: (id: number, auto_renew: boolean) => request<unknown>("PATCH", `/domains/${id}/certificate`, { auto_renew }),
  acmeSettings: () => request<{ settings: Record<string, string> }>("GET", "/server/settings"),
  saveSettings: (settings: Record<string, string>) => request<unknown>("PUT", "/server/settings", { settings }),

  // ---- file manager ----
  list: (path: string, acc?: number) => request<{ entries: FSEntry[]; total: number }>("GET", "/files/list" + q({ path, limit: 5000, account_id: acc })),
  readText: (path: string, acc?: number) => request<{ binary: boolean; size: number; content?: string }>("GET", "/files/content" + q({ path, account_id: acc })),
  saveText: (path: string, content: string, acc?: number) => request<unknown>("PUT", "/files/content" + q({ account_id: acc }), { path, content }),
  fsOp: (op: string, body: Record<string, unknown>, acc?: number) => request<{ count: number; skipped: number }>("POST", `/files/${op}` + q({ account_id: acc }), body),
  search: (path: string, query: string, acc?: number) => request<{ paths: string[] }>("GET", "/files/search" + q({ path, q: query, account_id: acc })),
  usage: (path: string, acc?: number) => request<{ bytes: number; files: number; top: FSEntry[] }>("GET", "/files/usage" + q({ path, account_id: acc })),
  trash: (acc?: number) => request<{ items: TrashItem[] }>("GET", "/files/trash" + q({ account_id: acc })),
  downloadUrl: (path: string, acc?: number) => "/api/v1/files/download" + q({ path, account_id: acc }),
  uploadChunk: async (path: string, uploadId: string, offset: number, final: boolean, data: Blob, acc?: number) => {
    const res = await fetch("/api/v1/files/upload" + q({ path, upload_id: uploadId, offset, final: final ? "true" : "false", overwrite: "true", account_id: acc }), {
      method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf, "Content-Type": "application/octet-stream" }, body: data,
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new ApiError(res.status, d.code ?? "error", d.detail || d.title || res.statusText);
    }
  },
};

function q(params: Record<string, string | number | undefined>): string {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") s.set(k, String(v));
  const out = s.toString();
  return out ? "?" + out : "";
}

export const fmtBytes = (n: number) => {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
};
export const fmtUptime = (s: number) => {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return `${d}d ${h}h ${m}m`;
};
