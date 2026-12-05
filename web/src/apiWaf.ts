// The web firewall (ModSecurity) per website, for customers and whoever manages them.
import { request } from "./api";

export interface WafDomain { id: number; name: string; aliases: string[] | null; enabled: boolean }
export interface WafList { installed: boolean; mode: "off" | "detect" | "block"; domains: WafDomain[] }

export const waf = {
  list: (accountId?: number) => request<WafList>("GET", "/waf" + (accountId ? `?account_id=${accountId}` : "")),
  set: (domainId: number, enabled: boolean) => request<{ enabled: boolean }>("PUT", `/domains/${domainId}/waf`, { enabled }),
};
