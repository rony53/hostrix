// One description of everything reachable in the panel: the dashboard tiles, the header menu and
// the search box are all generated from it, so they cannot drift apart.
import { User } from "./api";
import { IconName, Tone } from "./components/Icon";

export type Page = "dashboard" | "git" | "apps" | "backups" | "cron" | "php" | "phpversions" | "servernames" | "update" | "status" | "accounts" | "adduser" | "packages" | "resellerpackages" | "domains" | "files" | "databases" | "dns" | "access" | "mail" | "security" | "api" | "apidocs" | "usage" | "protection" | "waf" | "forwarders" | "autoresponders" | "vacation" | "spam" | "lists" | "mx";

export type DomainTab = "settings" | "ssl" | "redirects" | "php" | "errors" | "protect";
// What the Domains page should open on when it is reached from a tile.
export interface DomainFocus { domainId?: number; tab?: DomainTab; add?: "subdomain" | "alias" }
export interface Tile { label: string; page: Page; icon: IconName; tone?: Tone; words?: string; tab?: DomainTab; add?: "subdomain" | "alias"; launch?: "phpmyadmin" }
export interface Section { title: string; tiles: Tile[] }

export const pageTitles: Record<Page, string> = {
  dashboard: "Dashboard", apps: "Node.js Apps", git: "Git Deploy", backups: "Backups", cron: "Cron Jobs", php: "PHP INI Settings", phpversions: "PHP Versions", servernames: "Server Name and Nameservers", update: "Update Hostrix", status: "Server status", accounts: "Accounts", adduser: "Add new user", packages: "Packages", resellerpackages: "Reseller Packages", domains: "Domains",
  files: "File manager", databases: "Databases", dns: "DNS", access: "FTP and SSH", mail: "E-mail", forwarders: "Forwarders", autoresponders: "Autoresponders", vacation: "Vacation Messages", spam: "SPAM Filters", lists: "Mailing Lists", mx: "MX Records", security: "Password and Security", api: "API and MCP", apidocs: "API Documentation", usage: "Disk and Bandwidth Use", protection: "Server Protection", waf: "ModSecurity",
};

// The same for every role; administrators and resellers pick the customer on the page.
const emailSection: Section = { title: "E-mail", tiles: [
  { label: "E-mail Accounts", page: "mail", icon: "mail", words: "mailbox imap smtp pop3 dkim spf webmail" },
  { label: "Forwarders", page: "forwarders", icon: "signpost", words: "email forward redirect alias" },
  { label: "Autoresponders", page: "autoresponders", icon: "mail", tone: "green", words: "email automatic reply" },
  { label: "Vacation Messages", page: "vacation", icon: "phone", tone: "orange", words: "email holiday away out of office" },
  { label: "SPAM Filters", page: "spam", icon: "shield", tone: "purple", words: "email junk block allow" },
  { label: "Mailing Lists", page: "lists", icon: "users", words: "email group newsletter distribution" },
  { label: "MX Records", page: "mx", icon: "dns", words: "email mail server dns" },
] };

// Customers manage one hosting account, so their tiles are grouped by what they do with it.
const customerSections: Section[] = [
  { title: "Account Manager", tiles: [
    { label: "Domains", page: "domains", icon: "globe", words: "addon add domain" },
    { label: "Subdomain Management", page: "domains", icon: "server", tone: "purple", add: "subdomain" },
    { label: "DNS Management", page: "dns", icon: "dns", tone: "purple", words: "zone nameserver dnssec mx txt" },
    { label: "SSL/TLS Certificates", page: "domains", icon: "shield", tone: "orange", tab: "ssl", words: "https letsencrypt wildcard" },
    { label: "Disk & Bandwidth", page: "usage", icon: "chart", tone: "green", words: "usage quota traffic space" },
    { label: "FTP Management", page: "access", icon: "upload", tone: "orange", words: "ftps" },
    { label: "Databases", page: "databases", icon: "database", words: "mysql mariadb users export import" },
    { label: "Domain Pointers", page: "domains", icon: "pointer", add: "alias", words: "alias parked" },
    { label: "Site Redirects", page: "domains", icon: "signpost", tone: "orange", tab: "redirects" },
    { label: "Hotlink Protection", page: "domains", icon: "lock", tone: "purple", tab: "settings", words: "www https docroot" },
    { label: "PHP INI Settings", page: "php", icon: "php", words: "version memory limit upload size php.ini" },
  ] },
  emailSection,
  { title: "Advanced Features", tiles: [
    { label: "API & MCP", page: "api", icon: "key", tone: "purple", words: "token ai assistant claude automation" },
    { label: "API Documentation", page: "apidocs", icon: "folder", tone: "purple", words: "api docs reference rest curl mcp help" },
    { label: "Node.js Apps", page: "apps", icon: "server", tone: "green", words: "javascript application npm" },
    { label: "Git Deploy", page: "git", icon: "upload", tone: "green", words: "repository github gitlab push webhook" },
    { label: "Backups", page: "backups", icon: "box", tone: "green", words: "restore download archive" },
    { label: "Cron Jobs", page: "cron", icon: "chart", tone: "purple", words: "scheduled tasks crontab" },
    { label: "SSH Keys", page: "access", icon: "key", tone: "orange", words: "sftp shell login keys" },
    { label: "Two-Step Authentication", page: "security", icon: "phone", words: "2fa totp password" },
    { label: "Password Protected Directories", page: "domains", icon: "folderLock", tone: "orange", tab: "protect" },
    { label: "ModSecurity", page: "waf", icon: "shield", tone: "green", words: "mod security waf web application firewall attack protection" },
    { label: "Custom Error Pages", page: "domains", icon: "alert", tone: "purple", tab: "errors", words: "404" },
  ] },
  { title: "System Info & Files", tiles: [
    { label: "File Manager", page: "files", icon: "folder", tone: "orange", words: "upload edit archive trash" },
    { label: "My Account", page: "accounts", icon: "users", words: "profile email" },
    { label: "Change Password", page: "security", icon: "key", tone: "orange", words: "login sign in security" },
  ] },
  { title: "Extra Features", tiles: [
    { label: "phpMyAdmin", page: "databases", icon: "chart", tone: "green", words: "sql", launch: "phpmyadmin" },
  ] },
];

export function sectionsFor(role: User["role"]): Section[] {
  const admin = role === "admin";
  const manager = admin || role === "reseller";
  if (role === "user") return customerSections;
  const out: Section[] = [];
  if (manager) out.push({ title: "Account Manager", tiles: [
    { label: "Add New Account", page: "adduser", icon: "userPlus", words: "create user reseller admin" },
    { label: "All Accounts", page: "accounts", icon: "users", words: "users suspend delete" },
    { label: "Hosting Packages", page: "packages", icon: "box", words: "plans limits quota" },
    ...(admin ? [{ label: "Reseller Packages", page: "resellerpackages", icon: "box", tone: "purple", words: "reseller plans limits allowance" } as Tile] : []),
    { label: "Disk & Bandwidth", page: "usage", icon: "chart", words: "usage quota traffic space" },
  ] });
  out.push({ title: "Websites & Files", tiles: [
    { label: "Domains", page: "domains", icon: "globe", words: "subdomain alias redirect" },
    { label: "SSL Certificates", page: "domains", icon: "lock", words: "tls https letsencrypt wildcard" },
    { label: "ModSecurity", page: "waf", icon: "shield", tone: "green", words: "mod security waf web application firewall attack protection" },
    { label: "PHP INI Settings", page: "php", icon: "php", words: "version memory limit upload size php.ini" },
    { label: "File Manager", page: "files", icon: "folder", words: "upload edit archive trash" },
    { label: "Node.js Apps", page: "apps", icon: "server", words: "javascript application npm" },
    { label: "Git Deploy", page: "git", icon: "upload", words: "repository github gitlab push webhook" },
    { label: "Backups", page: "backups", icon: "box", words: "restore download archive" },
    { label: "Cron Jobs", page: "cron", icon: "chart", words: "scheduled tasks crontab" },
  ] });
  out.push({ title: "Databases, DNS & Access", tiles: [
    { label: "Databases", page: "databases", icon: "database", words: "mysql mariadb phpmyadmin" },
    { label: "DNS Records", page: "dns", icon: "dns", words: "zone nameserver dnssec mx txt" },
    { label: "FTP Accounts", page: "access", icon: "upload", words: "ftps" },
    { label: "SSH Keys", page: "access", icon: "key", words: "sftp shell" },
  ] });
  out.push(emailSection);
  if (admin) out.push({ title: "Server Manager", tiles: [
    { label: "Server Statistics", page: "status", icon: "chart", words: "cpu memory disk load" },
    { label: "Server Protection", page: "protection", icon: "shield", tone: "orange", words: "firewall nftables port block unblock ip ban fail2ban crowdsec modsecurity waf brute force security" },
    { label: "System Services", page: "status", icon: "server", words: "restart nginx mariadb" },
    { label: "PHP Versions", page: "phpversions", icon: "php", tone: "purple", words: "install version 7.4 8.4 composer laravel" },
    { label: "Server PHP Settings", page: "php", icon: "php", tone: "purple", words: "ini upload memory limit" },
    { label: "Server Name & Nameservers", page: "servernames", icon: "dns", words: "hostname ns1 ns2 nameserver dns" },
    { label: "Update Hostrix", page: "update", icon: "upload", tone: "green", words: "upgrade version release github" },
    { label: "Admin Password", page: "security", icon: "key", tone: "orange", words: "change update password login sign in" },
  ] });
  out.push({ title: "My Security", tiles: [
    { label: "Password & Two-Factor", page: "security", icon: "shield", words: "2fa totp change password" },
    { label: "API & MCP", page: "api", icon: "key", words: "token ai assistant claude billing login url" },
    { label: "API Documentation", page: "apidocs", icon: "folder", words: "api docs reference rest curl mcp help" },
  ] });
  return out;
}

export const matches = (t: Tile, q: string) => `${t.label} ${t.words ?? ""}`.toLowerCase().includes(q.trim().toLowerCase());
