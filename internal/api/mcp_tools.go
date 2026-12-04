package api

import (
	"net/http"
	"slices"
	"strings"
)

type paramIn int

const (
	inBody paramIn = iota
	inQuery
	inPath
)

type mcpParam struct {
	name, kind, desc string // kind is a JSON schema type
	in               paramIn
	required         bool
	enum             []string
	items            string // type of array elements
	self             bool   // a missing value means the caller's own account
}

type mcpRole int

const (
	anyRole  mcpRole = iota
	provider         // administrators and resellers
	adminOnly
)

type mcpTool struct {
	name, desc   string
	method, path string // path is empty for the generic request tool
	role         mcpRole
	hosting      bool // administrators and resellers may name a customer with account_id
	destructive  bool
	scope        string // an exact token scope instead of read/write
	args         []mcpParam
}

func (t mcpTool) readOnly() bool { return t.method == http.MethodGet }

// offered mirrors what the API would accept, so an assistant only sees tools that can work.
func (t mcpTool) offered(p *principal) bool {
	switch {
	case t.role == provider && p.User.Role == "user", t.role == adminOnly && p.User.Role != "admin":
		return false
	case t.scope != "":
		return hasScope(p.Token.Scopes, t.scope)
	case t.path == "": // the generic tool; each call is checked against the scope
		return tokenAllows(p.Token.Scopes, false)
	}
	return tokenAllows(p.Token.Scopes, !t.readOnly())
}

func (t mcpTool) params(p *principal) []mcpParam {
	if !t.hosting || p.User.Role == "user" {
		return t.args
	}
	return append(slices.Clone(t.args), mcpParam{name: "account_id", kind: "integer", in: inQuery,
		desc: "id of the customer account to act on (see list_accounts)"})
}

func (t mcpTool) describe(p *principal) map[string]any {
	props, required := map[string]any{}, []string{}
	for _, a := range t.params(p) {
		s := map[string]any{"type": a.kind}
		if a.desc != "" {
			s["description"] = a.desc
		}
		if a.enum != nil {
			s["enum"] = a.enum
		}
		if a.items != "" {
			s["items"] = map[string]any{"type": a.items}
		}
		props[a.name] = s
		if a.required {
			required = append(required, a.name)
		}
	}
	return map[string]any{"name": t.name, "description": t.desc,
		"inputSchema": map[string]any{"type": "object", "properties": props, "required": required},
		"annotations": map[string]any{"readOnlyHint": t.readOnly(), "destructiveHint": t.destructive}}
}

// ---- parameter helpers ----

func arg(name, kind, desc string) mcpParam { return mcpParam{name: name, kind: kind, desc: desc} }
func must(p mcpParam) mcpParam             { p.required = true; return p }
func query(p mcpParam) mcpParam            { p.in = inQuery; return p }
func oneOf(p mcpParam, v string) mcpParam  { p.enum = strings.Fields(v); return p }
func list(p mcpParam, of string) mcpParam  { p.kind, p.items = "array", of; return p }
func id(name, desc string) mcpParam {
	return mcpParam{name: name, kind: "integer", desc: desc, in: inPath, required: true}
}
func ownAccount() mcpParam {
	return mcpParam{name: "account_id", kind: "integer", in: inPath, self: true, desc: "account id; leave out for your own account"}
}

var (
	monthArg  = query(arg("month", "string", "month as 2026-12; default: the current month"))
	limitArg  = query(arg("limit", "integer", "page size (at most 500)"))
	offsetArg = query(arg("offset", "integer", "rows to skip"))
	password  = arg("password", "string", "a strong password")
	quota     = arg("quota_mb", "integer", "size limit in MB")
)

// mcpTools are the common tasks; api_request reaches everything else.
var mcpTools = []mcpTool{
	{name: "whoami", desc: "The account of this token, its role and hosting plan.", method: "GET", path: "/api/v1/auth/me"},

	// accounts (hosting providers)
	{name: "list_accounts", desc: "List accounts you manage.", method: "GET", path: "/api/v1/accounts", role: provider,
		args: []mcpParam{limitArg, offsetArg}},
	{name: "get_account", desc: "One account.", method: "GET", path: "/api/v1/accounts/{account_id}", role: provider,
		args: []mcpParam{id("account_id", "")}},
	{name: "list_packages", desc: "Hosting plans, with their ids and limits.", method: "GET", path: "/api/v1/packages", role: provider},
	{name: "create_account", desc: "Create a hosting account (or a reseller).", method: "POST", path: "/api/v1/accounts", role: provider,
		args: []mcpParam{must(arg("username", "string", "3-24 lower-case letters and digits, starting with a letter")),
			must(arg("email", "string", "")), must(password), oneOf(arg("role", "string", "default user"), "user reseller admin"),
			arg("package_id", "integer", "hosting plan; required for role user"),
			arg("domain", "string", "primary domain, such as example.com; required for role user"), arg("parent_id", "integer", "administrators: owning reseller"),
			arg("reseller_package_id", "integer", "administrators, role reseller: its reseller package")}},
	{name: "change_account_package", desc: "Move an account to another hosting plan.", method: "PATCH", path: "/api/v1/accounts/{account_id}", role: provider,
		args: []mcpParam{id("account_id", ""), must(arg("package_id", "integer", ""))}},
	{name: "suspend_account", desc: "Suspend an account: its sites answer 503 and logins are refused.", method: "POST",
		path: "/api/v1/accounts/{account_id}/suspend", role: provider, destructive: true,
		args: []mcpParam{id("account_id", ""), arg("reason", "string", "")}},
	{name: "unsuspend_account", desc: "Reactivate a suspended account.", method: "POST", path: "/api/v1/accounts/{account_id}/unsuspend",
		role: provider, args: []mcpParam{id("account_id", "")}},
	{name: "delete_account", desc: "Permanently delete an account with its sites, databases and e-mail.", method: "DELETE",
		path: "/api/v1/accounts/{account_id}", role: provider, destructive: true,
		args: []mcpParam{id("account_id", ""), query(arg("keep_home", "boolean", "keep the files"))}},
	{name: "create_login_url", desc: "A one-time link (valid 2 minutes) that signs a browser in to a customer's control panel.",
		method: "POST", path: "/api/v1/accounts/{account_id}/login-url", role: provider, scope: scopeLogin,
		args: []mcpParam{id("account_id", "")}},

	// disk and bandwidth
	{name: "get_usage", desc: "Disk use and web traffic of one account, per day for the month, with the plan limits.", method: "GET",
		path: "/api/v1/accounts/{account_id}/usage", args: []mcpParam{ownAccount(), monthArg}},
	{name: "list_usage", desc: "Disk use and web traffic of every account you manage.", method: "GET", path: "/api/v1/usage", role: provider,
		args: []mcpParam{monthArg, limitArg, offsetArg}},
	{name: "refresh_usage", desc: "Measure disk use and traffic now instead of waiting for the hourly run.", method: "POST",
		path: "/api/v1/accounts/{account_id}/usage/refresh", args: []mcpParam{ownAccount()}},

	// domains, PHP, SSL
	{name: "list_domains", desc: "Domains of the account.", method: "GET", path: "/api/v1/domains", hosting: true},
	{name: "get_domain", desc: "One domain with its settings and certificate.", method: "GET", path: "/api/v1/domains/{domain_id}",
		args: []mcpParam{id("domain_id", "")}},
	{name: "list_php_versions", desc: "PHP versions available on the server.", method: "GET", path: "/api/v1/php/versions"},
	{name: "create_domain", desc: "Add a domain. Its web folder, DNS zone and a certificate are set up.", method: "POST", path: "/api/v1/domains", hosting: true,
		args: []mcpParam{must(arg("name", "string", "such as example.com")), must(oneOf(arg("type", "string", ""), "primary addon subdomain alias")),
			arg("parent_id", "integer", "for a subdomain or alias: the domain it belongs to"),
			arg("docroot", "string", "web folder below the home directory"), arg("php_version", "string", "such as 8.3")}},
	{name: "update_domain", desc: "Change a domain's settings.", method: "PATCH", path: "/api/v1/domains/{domain_id}",
		args: []mcpParam{id("domain_id", ""), arg("docroot", "string", ""), arg("php_version", "string", ""),
			arg("force_https", "boolean", ""), oneOf(arg("www_mode", "string", ""), "none add_www strip_www")}},
	{name: "delete_domain", desc: "Remove a domain with its web server settings and DNS zone.", method: "DELETE",
		path: "/api/v1/domains/{domain_id}", destructive: true, args: []mcpParam{id("domain_id", "")}},
	{name: "issue_ssl_certificate", desc: "Get a free Let's Encrypt certificate. The domain must already point to this server.",
		method: "POST", path: "/api/v1/domains/{domain_id}/certificate/issue",
		args: []mcpParam{id("domain_id", ""), arg("wildcard", "boolean", "also cover *.domain")}},

	// DNS
	{name: "list_dns_zones", desc: "DNS zones of the account.", method: "GET", path: "/api/v1/dns/zones", hosting: true},
	{name: "list_dns_records", desc: "Records of a zone.", method: "GET", path: "/api/v1/dns/zones/{zone_id}/records",
		args: []mcpParam{id("zone_id", "")}},
	{name: "add_dns_record", desc: "Add a DNS record.", method: "POST", path: "/api/v1/dns/zones/{zone_id}/records",
		args: []mcpParam{id("zone_id", ""), must(arg("name", "string", "")), must(arg("type", "string", "A, AAAA, CNAME, MX, TXT, ...")),
			must(arg("content", "string", "")), arg("ttl", "integer", "seconds")}},
	{name: "update_dns_record", desc: "Replace a DNS record.", method: "PUT", path: "/api/v1/dns/zones/{zone_id}/records/{record_id}",
		args: []mcpParam{id("zone_id", ""), id("record_id", ""), must(arg("name", "string", "")), must(arg("type", "string", "")),
			must(arg("content", "string", "")), arg("ttl", "integer", "")}},
	{name: "delete_dns_record", desc: "Delete a DNS record.", method: "DELETE", path: "/api/v1/dns/zones/{zone_id}/records/{record_id}",
		destructive: true, args: []mcpParam{id("zone_id", ""), id("record_id", "")}},

	// databases
	{name: "list_databases", desc: "Databases and database users.", method: "GET", path: "/api/v1/databases", hosting: true},
	{name: "create_database", desc: "Create a MariaDB database.", method: "POST", path: "/api/v1/databases", hosting: true,
		args: []mcpParam{must(arg("name", "string", "the account name is put in front"))}},
	{name: "delete_database", desc: "Delete a database and its data.", method: "DELETE", path: "/api/v1/databases/{database_id}",
		destructive: true, args: []mcpParam{id("database_id", "")}},
	{name: "create_database_user", desc: "Create a database user.", method: "POST", path: "/api/v1/db-users", hosting: true,
		args: []mcpParam{must(arg("name", "string", "")), must(password)}},
	{name: "set_database_grants", desc: "Set which databases a database user may use. This replaces all its grants.", method: "PUT",
		path: "/api/v1/db-users/{db_user_id}/grants", destructive: true,
		args: []mcpParam{id("db_user_id", ""), must(list(arg("grants", "", `items: {"database_id": 1, "privileges": ["SELECT", ...]}`), "object"))}},

	// FTP and SSH users
	{name: "list_ftp_accounts", desc: "FTP users.", method: "GET", path: "/api/v1/ftp-accounts", hosting: true},
	{name: "create_ftp_account", desc: "Add an FTP user.", method: "POST", path: "/api/v1/ftp-accounts", hosting: true,
		args: []mcpParam{must(arg("name", "string", "")), must(password), arg("home_subdir", "string", "folder it is limited to"), quota}},
	{name: "delete_ftp_account", desc: "Remove an FTP user.", method: "DELETE", path: "/api/v1/ftp-accounts/{ftp_account_id}",
		destructive: true, args: []mcpParam{id("ftp_account_id", "")}},
	{name: "list_ssh_keys", desc: "SSH keys.", method: "GET", path: "/api/v1/ssh-keys", hosting: true},
	{name: "add_ssh_key", desc: "Add an SSH public key.", method: "POST", path: "/api/v1/ssh-keys", hosting: true,
		args: []mcpParam{must(arg("label", "string", "")), must(arg("public_key", "string", ""))}},

	// e-mail
	{name: "list_mail", desc: "Mail domains and mailboxes.", method: "GET", path: "/api/v1/mail", hosting: true},
	{name: "enable_mail_for_domain", desc: "Turn e-mail on for a domain.", method: "POST", path: "/api/v1/mail/domains/{domain_id}",
		args: []mcpParam{id("domain_id", "")}},
	{name: "create_mailbox", desc: "Add an e-mail address with a mailbox.", method: "POST", path: "/api/v1/mail/mailboxes", hosting: true,
		args: []mcpParam{must(arg("domain_id", "integer", "")), must(arg("local_part", "string", "the part before @")), must(password), quota}},
	{name: "update_mailbox", desc: "Change a mailbox's password, size limit or status.", method: "PATCH", path: "/api/v1/mail/mailboxes/{mailbox_id}",
		args: []mcpParam{id("mailbox_id", ""), password, quota, oneOf(arg("status", "string", ""), "active suspended")}},
	{name: "delete_mailbox", desc: "Delete a mailbox and its messages.", method: "DELETE", path: "/api/v1/mail/mailboxes/{mailbox_id}",
		destructive: true, args: []mcpParam{id("mailbox_id", "")}},

	// files
	{name: "list_files", desc: "List a folder below the home directory.", method: "GET", path: "/api/v1/files/list", hosting: true,
		args: []mcpParam{query(arg("path", "string", "folder; \".\" is the home directory"))}},
	{name: "read_file", desc: "Read a text file.", method: "GET", path: "/api/v1/files/content", hosting: true,
		args: []mcpParam{must(query(arg("path", "string", "")))}},
	{name: "write_file", desc: "Create or replace a text file.", method: "PUT", path: "/api/v1/files/content", hosting: true, destructive: true,
		args: []mcpParam{must(arg("path", "string", "")), must(arg("content", "string", ""))}},
	{name: "create_folder", desc: "Create a folder.", method: "POST", path: "/api/v1/files/mkdir", hosting: true,
		args: []mcpParam{must(arg("path", "string", "")), arg("parents", "boolean", "create missing parent folders")}},
	{name: "delete_files", desc: "Move files or folders to the trash.", method: "POST", path: "/api/v1/files/delete", hosting: true, destructive: true,
		args: []mcpParam{must(list(arg("paths", "", ""), "string")), arg("permanent", "boolean", "delete for good instead")}},

	// scheduled jobs, applications, backups
	{name: "list_cron_jobs", desc: "Scheduled jobs.", method: "GET", path: "/api/v1/cron-jobs", hosting: true},
	{name: "create_cron_job", desc: "Schedule a command.", method: "POST", path: "/api/v1/cron-jobs", hosting: true,
		args: []mcpParam{must(arg("schedule", "string", "five cron fields")), must(arg("command", "string", "")), arg("enabled", "boolean", "")}},
	{name: "delete_cron_job", desc: "Remove a scheduled job.", method: "DELETE", path: "/api/v1/cron-jobs/{cron_job_id}",
		destructive: true, args: []mcpParam{id("cron_job_id", "")}},
	{name: "list_apps", desc: "Node.js applications.", method: "GET", path: "/api/v1/apps", hosting: true},
	{name: "control_app", desc: "Start, stop or restart an application.", method: "POST", path: "/api/v1/apps/{app_id}/{action}",
		args: []mcpParam{id("app_id", ""), {name: "action", kind: "string", in: inPath, required: true, enum: []string{"start", "stop", "restart"}}}},
	{name: "list_backups", desc: "Backups and the backup schedule.", method: "GET", path: "/api/v1/backups", hosting: true},
	{name: "create_backup", desc: "Back up files and/or databases now.", method: "POST", path: "/api/v1/backups", hosting: true,
		args: []mcpParam{must(arg("files", "boolean", "")), must(arg("databases", "boolean", ""))}},
	{name: "restore_backup", desc: "Restore a backup over the current files and/or databases.", method: "POST",
		path: "/api/v1/backups/{backup_id}/restore", destructive: true,
		args: []mcpParam{id("backup_id", ""), must(arg("files", "boolean", "")), must(arg("databases", "boolean", ""))}},

	// server
	{name: "get_server_stats", desc: "Load, memory and disk of the server.", method: "GET", path: "/api/v1/server/stats", role: adminOnly},
	{name: "list_services", desc: "State of the server's services.", method: "GET", path: "/api/v1/server/services", role: adminOnly},

	{name: "api_request", desc: "Call any other endpoint of the panel's REST API (below /api/v1/), for example " +
		"redirects, protected folders, PHP settings, certificates, DNSSEC, Git deployments or packages. " +
		"The token's rights apply. Prefer a dedicated tool when there is one.", destructive: true,
		args: []mcpParam{must(oneOf(arg("method", "string", ""), "GET POST PUT PATCH DELETE")),
			must(arg("path", "string", "such as /api/v1/domains/3/redirects")),
			arg("query", "object", "query parameters, such as {\"account_id\": 4}"), arg("body", "object", "JSON request body")}},
}
