// API tokens, one-time sign-in links and disk/bandwidth use.
import { request, User } from "./api";

export interface ApiToken { id: number; name: string; prefix: string; scopes: string; expires_at: string | null; last_used_at: string | null; created_at: string; can_copy: boolean }
export interface Usage {
  account_id: number; username: string; status: string;
  disk: { files_bytes: number; mail_bytes: number; databases_bytes: number; total_bytes: number; inodes: number; limit_mb: number; measured_at: string | null };
  bandwidth: { month: string; bytes: number; limit_mb: number; days?: { day: string; bytes: number }[] };
}

export interface LiveUsage {
  account_id: number; username: string;
  cpu_percent: number; cpu_limit_percent: number; // 100 = one core; limit 0 = unlimited
  memory_bytes: number; memory_limit_mb: number;
  processes: number; process_limit: number;
}

export const access = {
  usageLive: () => request<{ sampled_at: string; accounts: LiveUsage[] }>("GET", "/usage/live"),
  tokens: () => request<{ tokens: ApiToken[] }>("GET", "/auth/tokens"),
  createToken: (name: string, scopes: string[], expires_in_days: number) => request<{ id: number; token: string }>("POST", "/auth/tokens", { name, scopes, expires_in_days }),
  revealToken: (id: number) => request<{ token: string }>("POST", `/auth/tokens/${id}/reveal`),
  deleteToken: (id: number) => request<void>("DELETE", `/auth/tokens/${id}`),
  loginUrl: (accountId: number, expires_in_minutes?: number) => request<{ id: string; url: string; expires_at: string | null }>("POST", `/accounts/${accountId}/login-url`, expires_in_minutes === undefined ? undefined : { expires_in_minutes }),
  loginUrls: (accountId: number) => request<{ links: { id: string; expires_at: string | null }[] }>("GET", `/accounts/${accountId}/login-url`),
  deleteLoginUrls: (accountId: number, link?: string) => request<{ deleted: number }>("DELETE", `/accounts/${accountId}/login-url${link ? `?link=${link}` : ""}`),
  useLoginLink: (token: string) => request<{ user: User; csrf_token: string }>("POST", "/auth/login-link", { token }),
  usageList: (month: string) => request<{ month: string; accounts: Usage[] }>("GET", `/usage?limit=500&month=${month}`),
  usage: (accountId: number, month: string) => request<{ usage: Usage }>("GET", `/accounts/${accountId}/usage?month=${month}`),
  refreshUsage: (accountId: number, month: string) => request<{ usage: Usage }>("POST", `/accounts/${accountId}/usage/refresh?month=${month}`),
};
