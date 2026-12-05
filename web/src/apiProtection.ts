// Server protection API client: firewall, blocked addresses, Fail2ban, CrowdSec and ModSecurity.
import { request } from "./api";

export interface FirewallRule { action: "allow" | "deny"; protocol: "tcp" | "udp"; port_from: number; port_to: number; source?: string; comment?: string }
export interface FirewallConfig { enabled: boolean; closed_services: string[]; rules: FirewallRule[] }
export interface FirewallService { id: string; name: string; ports: string; open: boolean; locked: boolean }
export interface IPBlock { cidr: string; reason?: string; created: number; expires?: number }
export interface FirewallStatus { available: boolean; conflict?: string; config: FirewallConfig; services: FirewallService[] | null; blocks: IPBlock[] | null; deadline?: number }

export type Tool = "fail2ban" | "crowdsec" | "modsecurity";
export interface GuardTool { installed: boolean; running: boolean; state: "" | "queued" | "installing" | "failed" | "done"; message?: string }
export interface Fail2banSettings { ban_minutes: number; find_minutes: number; max_retry: number; ignore: string[] }
export interface WAFSettings { mode: "off" | "detect" | "block"; excluded_hosts: string[]; disabled_rules: number[] }
export interface WAFEvent { time: string; ip: string; host: string; uri: string; rule_id: number; message: string; blocked: boolean }
export interface GuardStatus {
  supported: boolean;
  fail2ban: GuardTool & { settings: Fail2banSettings; jails: { name: string; failed: number; banned: string[] }[] | null };
  crowdsec: GuardTool & { decisions: { value: string; reason: string; duration: string }[] | null };
  waf: GuardTool & { settings: WAFSettings; events: WAFEvent[] | null };
}

const fw = "/server/firewall";
const guards = "/server/guards";

export const protection = {
  firewall: () => request<FirewallStatus>("GET", fw),
  setFirewall: (c: FirewallConfig) => request<FirewallStatus>("PUT", fw, c),
  keep: () => request<FirewallStatus>("POST", fw + "/confirm"),
  undo: () => request<FirewallStatus>("POST", fw + "/revert"),
  block: (cidr: string, reason: string, minutes: number) => request<FirewallStatus>("POST", fw + "/blocks", { cidr, reason, minutes }),
  unblock: (cidr: string) => request<FirewallStatus>("DELETE", fw + "/blocks", { cidr }),
  guards: () => request<GuardStatus>("GET", guards),
  install: (tool: Tool, password: string, share_signals: boolean) => request<GuardStatus>("POST", guards + "/install", { tool, password, share_signals }),
  power: (tool: Tool, on: boolean) => request<GuardStatus>("POST", `${guards}/${tool}/power`, { on }),
  setFail2ban: (s: Fail2banSettings) => request<GuardStatus>("PUT", guards + "/fail2ban", s),
  setWAF: (s: WAFSettings) => request<GuardStatus>("PUT", guards + "/modsecurity", s),
};
