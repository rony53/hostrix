// Forwarders, automatic replies, spam filters and mailing lists.
import { getCsrf } from "./api";

interface Row { domain_id: number; domain: string }
export interface Forwarder extends Row { local_part: string; destinations: string[]; keep_copy: boolean }
export interface MailList extends Row { local_part: string; members: string[]; restricted: boolean }
export type ReplyKind = "autoresponder" | "vacation";
export interface Reply extends Row { local_part: string; kind: ReplyKind; subject: string; body: string; starts?: string; ends?: string; interval_days: number }
export interface Spam extends Row { action: "off" | "junk" | "delete"; level: number; allow: string[] | null; block: string[] | null }
export interface FeatureDomain { id: number; name: string; mailboxes: string[] }
export interface MailFeatures { available: boolean; ready: boolean; domains: FeatureDomain[]; forwarders: Forwarder[]; lists: MailList[]; replies: Reply[]; spam: Spam[] }

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = getCsrf();
  const res = await fetch("/api/v1" + path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error(data.detail || data.title || res.statusText);
  return data as T;
}

const at = (domain: number, what: string) => `/mail/domains/${domain}/${what}`;
const name = encodeURIComponent;

export const apiMail = {
  features: (acc?: number) => request<MailFeatures>("GET", "/mail/features" + (acc ? `?account_id=${acc}` : "")),
  forwarderSave: (d: number, local: string, b: { destinations: string[]; keep_copy: boolean }) => request<unknown>("PUT", at(d, `forwarders/${name(local)}`), b),
  forwarderDelete: (d: number, local: string) => request<unknown>("DELETE", at(d, `forwarders/${name(local)}`)),
  listSave: (d: number, local: string, b: { members: string[]; restricted: boolean }) => request<unknown>("PUT", at(d, `lists/${name(local)}`), b),
  listDelete: (d: number, local: string) => request<unknown>("DELETE", at(d, `lists/${name(local)}`)),
  replySave: (d: number, kind: ReplyKind, local: string, b: { subject: string; body: string; starts?: string; ends?: string; interval_days: number }) => request<unknown>("PUT", at(d, `replies/${kind}/${name(local)}`), b),
  replyDelete: (d: number, kind: ReplyKind, local: string) => request<unknown>("DELETE", at(d, `replies/${kind}/${name(local)}`)),
  spamSave: (d: number, b: { action: string; level: number; allow: string[]; block: string[] }) => request<unknown>("PUT", at(d, "spam"), b),
  upgrade: (password: string) => request<unknown>("POST", "/server/mail/upgrade", { password }),
};

// addresses typed one per line, or separated by commas or spaces
export const splitAddresses = (s: string) => s.split(/[\s,;]+/).filter(Boolean);
