package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

// Browsers do not separate cookies by port, so each listener needs its own session cookie.
// With one shared name, signing in as a customer on :2083 silently replaced the administrator's
// session on :2087 (and the other way round) in the same browser.
const (
	cookieName     = "__Host-hx_session" // admin listener
	userCookieName = "__Host-hx_user"    // user listener
)

func (rt *router) sessionCookie() string {
	if rt.kind == KindUser {
		return userCookieName
	}
	return cookieName
}

// principal is the authenticated caller of a request.
type principal struct {
	User    *store.User
	Session *store.Session  // nil for API-token requests
	Token   *store.APIToken // nil for cookie sessions
}

func (p *principal) actor() proto.Actor {
	a := proto.Actor{UserID: p.User.ID, Username: p.User.Username, Role: p.User.Role}
	if p.Session != nil && p.Session.ImpersonatorID != nil {
		a.Impersonator = *p.Session.ImpersonatorID
	}
	return a
}

type router struct {
	s    *Server
	kind string
	mux  *http.ServeMux
}

type authedFn func(w http.ResponseWriter, r *http.Request, p *principal)

type routeOpts struct {
	cookieOnly bool   // API tokens refused (credential/2FA/token management)
	ownerOnly  bool   // refused while somebody else is signed in as the account
	scope      string // API tokens need exactly this scope instead of read/write
}

func (rt *router) routes() {
	s := rt.s
	m := rt.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })

	// auth
	m.HandleFunc("POST /api/v1/auth/login", rt.login)
	m.HandleFunc("POST /api/v1/auth/login-link", rt.loginLinkUse)
	m.HandleFunc("POST /api/v1/auth/logout", rt.authed(rt.logout, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/auth/me", rt.authed(rt.me, routeOpts{}))
	m.HandleFunc("POST /api/v1/auth/password", rt.authed(rt.changePassword, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/auth/totp/enroll", rt.authed(rt.totpEnroll, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/auth/totp/verify", rt.authed(rt.totpVerify, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/auth/totp/disable", rt.authed(rt.totpDisable, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("GET /api/v1/auth/tokens", rt.authed(rt.tokenList, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/auth/tokens", rt.authed(rt.tokenCreate, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/auth/tokens/{id}/reveal", rt.authed(rt.tokenReveal, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("DELETE /api/v1/auth/tokens/{id}", rt.authed(rt.tokenDelete, routeOpts{cookieOnly: true, ownerOnly: true}))

	// accounts
	m.HandleFunc("GET /api/v1/accounts", rt.authed(rt.accountList, routeOpts{}))
	m.HandleFunc("POST /api/v1/accounts", rt.authed(rt.accountCreate, routeOpts{}))
	m.HandleFunc("GET /api/v1/accounts/{id}", rt.authed(rt.accountGet, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/accounts/{id}", rt.authed(rt.accountPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/accounts/{id}", rt.authed(rt.accountDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/accounts/{id}/password", rt.authed(rt.accountPassword, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/accounts/{id}/login-url", rt.authed(rt.loginURLCreate, routeOpts{scope: scopeLogin, ownerOnly: true}))
	m.HandleFunc("GET /api/v1/accounts/{id}/login-url", rt.authed(rt.loginURLList, routeOpts{scope: scopeLogin, ownerOnly: true}))
	m.HandleFunc("DELETE /api/v1/accounts/{id}/login-url", rt.authed(rt.loginURLDelete, routeOpts{scope: scopeLogin, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/accounts/{id}/suspend", rt.authed(rt.accountSuspend, routeOpts{}))
	m.HandleFunc("POST /api/v1/accounts/{id}/unsuspend", rt.authed(rt.accountUnsuspend, routeOpts{}))

	m.HandleFunc("GET /api/v1/usage", rt.authed(rt.usageList, routeOpts{}))
	m.HandleFunc("GET /api/v1/usage/live", rt.authed(rt.usageLive, routeOpts{}))
	m.HandleFunc("GET /api/v1/accounts/{id}/usage", rt.authed(rt.usageGet, routeOpts{}))
	m.HandleFunc("POST /api/v1/accounts/{id}/usage/refresh", rt.authed(rt.usageRefresh, routeOpts{}))

	m.HandleFunc("GET /api/v1/accounts/{id}/reseller", rt.authed(rt.resellerOverview, routeOpts{}))

	// reseller packages (administrators)
	m.HandleFunc("GET /api/v1/reseller-packages", rt.authed(rt.resellerPackageList, routeOpts{}))
	m.HandleFunc("POST /api/v1/reseller-packages", rt.authed(rt.resellerPackageCreate, routeOpts{}))
	m.HandleFunc("PUT /api/v1/reseller-packages/{id}", rt.authed(rt.resellerPackageUpdate, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/reseller-packages/{id}", rt.authed(rt.resellerPackageDelete, routeOpts{}))

	// packages
	m.HandleFunc("GET /api/v1/packages", rt.authed(rt.packageList, routeOpts{}))
	m.HandleFunc("POST /api/v1/packages", rt.authed(rt.packageCreate, routeOpts{}))
	m.HandleFunc("GET /api/v1/packages/{id}", rt.authed(rt.packageGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/packages/{id}", rt.authed(rt.packageUpdate, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/packages/{id}", rt.authed(rt.packageDelete, routeOpts{}))

	// web hosting: domains, PHP, SSL
	m.HandleFunc("GET /api/v1/php/settings", rt.authed(rt.phpPolicyGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/server/php-settings", rt.authed(rt.phpPolicyPut, routeOpts{}))
	m.HandleFunc("GET /api/v1/php/versions", rt.authed(rt.phpVersionsHandler, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains", rt.authed(rt.domainList, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains", rt.authed(rt.domainCreate, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains/{id}", rt.authed(rt.domainGet, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/domains/{id}", rt.authed(rt.domainPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}", rt.authed(rt.domainDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/sync", rt.authed(rt.domainSync, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/fix-permissions", rt.authed(rt.domainFixPerms, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains/{id}/redirects", rt.authed(rt.redirectList, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/redirects", rt.authed(rt.redirectAdd, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}/redirects/{rid}", rt.authed(rt.redirectDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/waf", rt.authed(rt.wafList, routeOpts{cookieOnly: true}))
	m.HandleFunc("PUT /api/v1/domains/{id}/waf", rt.authed(rt.wafDomainPut, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/domains/{id}/php", rt.authed(rt.phpSettingsGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/domains/{id}/php", rt.authed(rt.phpSettingsPut, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains/{id}/error-pages", rt.authed(rt.errorPagesGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/domains/{id}/error-pages", rt.authed(rt.errorPagePut, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}/error-pages/{code}", rt.authed(rt.errorPageDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains/{id}/protected-dirs", rt.authed(rt.protectedList, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/protected-dirs", rt.authed(rt.protectedAdd, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}/protected-dirs/{pid}", rt.authed(rt.protectedDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/protected-dirs/{pid}/users", rt.authed(rt.protectedUserAdd, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}/protected-dirs/{pid}/users/{uid}", rt.authed(rt.protectedUserDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/domains/{id}/certificate", rt.authed(rt.certGet, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/domains/{id}/certificate", rt.authed(rt.certPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/domains/{id}/certificate", rt.authed(rt.certDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/certificate/issue", rt.authed(rt.certIssue, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/certificate/upload", rt.authed(rt.certUpload, routeOpts{}))
	m.HandleFunc("POST /api/v1/domains/{id}/certificate/self-signed", rt.authed(rt.certSelfSigned, routeOpts{}))

	// file manager
	m.HandleFunc("GET /api/v1/files/list", rt.authed(rt.fsList, routeOpts{}))
	m.HandleFunc("GET /api/v1/files/stat", rt.authed(rt.fsStat, routeOpts{}))
	m.HandleFunc("GET /api/v1/files/content", rt.authed(rt.fsContentGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/files/content", rt.authed(rt.fsContentPut, routeOpts{}))
	m.HandleFunc("GET /api/v1/files/download", rt.authed(rt.fsDownload, routeOpts{}))
	m.HandleFunc("POST /api/v1/files/upload", rt.authed(rt.fsUpload, routeOpts{}))
	m.HandleFunc("POST /api/v1/files/upload/abort", rt.authed(rt.fsUploadAbort, routeOpts{}))
	m.HandleFunc("POST /api/v1/files/mkdir", rt.authed(rt.fsMkdir(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/touch", rt.authed(rt.fsTouch(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/move", rt.authed(rt.fsMove(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/copy", rt.authed(rt.fsCopy(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/delete", rt.authed(rt.fsDelete(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/chmod", rt.authed(rt.fsChmod(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/archive", rt.authed(rt.fsArchive(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/extract", rt.authed(rt.fsExtract(), routeOpts{}))
	m.HandleFunc("GET /api/v1/files/search", rt.authed(rt.fsSearch, routeOpts{}))
	m.HandleFunc("GET /api/v1/files/usage", rt.authed(rt.fsUsage, routeOpts{}))
	m.HandleFunc("GET /api/v1/files/trash", rt.authed(rt.fsTrashList, routeOpts{}))
	m.HandleFunc("POST /api/v1/files/trash/restore", rt.authed(rt.fsTrashRestore(), routeOpts{}))
	m.HandleFunc("POST /api/v1/files/trash/empty", rt.authed(rt.fsTrashEmpty(), routeOpts{}))

	// databases
	m.HandleFunc("GET /api/v1/databases", rt.authed(rt.dbList, routeOpts{}))
	m.HandleFunc("POST /api/v1/databases", rt.authed(rt.dbCreate, routeOpts{}))
	m.HandleFunc("POST /api/v1/databases/sso", rt.authed(rt.dbSSO, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/databases/{id}", rt.authed(rt.dbGet, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/databases/{id}", rt.authed(rt.dbDelete, routeOpts{}))
	for _, op := range []string{"optimize", "repair", "analyze", "check"} {
		m.HandleFunc("POST /api/v1/databases/{id}/"+op, rt.authed(rt.dbMaintain(op), routeOpts{}))
	}
	m.HandleFunc("POST /api/v1/databases/{id}/export", rt.authed(rt.dbExport, routeOpts{}))
	m.HandleFunc("POST /api/v1/databases/{id}/import", rt.authed(rt.dbImport, routeOpts{}))
	m.HandleFunc("POST /api/v1/db-users", rt.authed(rt.dbUserCreate, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/db-users/{id}", rt.authed(rt.dbUserPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/db-users/{id}", rt.authed(rt.dbUserDelete, routeOpts{}))
	m.HandleFunc("PUT /api/v1/db-users/{id}/grants", rt.authed(rt.dbGrantsPut, routeOpts{}))
	m.HandleFunc("POST /api/v1/db-remote-hosts", rt.authed(rt.remoteHostAdd, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/db-remote-hosts", rt.authed(rt.remoteHostDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/server/mariadb-remote", rt.authed(rt.mariadbRemote, routeOpts{}))

	// DNS
	m.HandleFunc("GET /api/v1/dns/zones", rt.authed(rt.zoneList, routeOpts{}))
	m.HandleFunc("GET /api/v1/dns/zones/{id}/records", rt.authed(rt.recordList, routeOpts{}))
	m.HandleFunc("POST /api/v1/dns/zones/{id}/records", rt.authed(rt.recordAdd, routeOpts{}))
	m.HandleFunc("PUT /api/v1/dns/zones/{id}/records/{rid}", rt.authed(rt.recordUpdate, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/dns/zones/{id}/records/{rid}", rt.authed(rt.recordDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/dns/zones/{id}/dnssec", rt.authed(rt.zoneDNSSEC, routeOpts{}))
	m.HandleFunc("POST /api/v1/dns/zones/{id}/sync", rt.authed(rt.zoneSync, routeOpts{}))
	m.HandleFunc("GET /api/v1/dns/template", rt.authed(rt.templateGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/dns/template", rt.authed(rt.templatePut, routeOpts{}))
	m.HandleFunc("GET /api/v1/dns/cluster", rt.authed(rt.clusterList, routeOpts{}))
	m.HandleFunc("POST /api/v1/dns/cluster", rt.authed(rt.clusterAdd, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/dns/cluster/{id}", rt.authed(rt.clusterDelete, routeOpts{}))

	// Git deployments; the webhook has no session and authenticates by the deployment's secret
	m.HandleFunc("GET /api/v1/git", rt.authed(rt.gitList, routeOpts{}))
	m.HandleFunc("POST /api/v1/git", rt.authed(rt.gitCreate, routeOpts{}))
	m.HandleFunc("GET /api/v1/git/{id}", rt.authed(rt.gitGet, routeOpts{cookieOnly: true}))
	m.HandleFunc("PATCH /api/v1/git/{id}", rt.authed(rt.gitPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/git/{id}", rt.authed(rt.gitDelete, routeOpts{}))
	m.HandleFunc("POST /api/v1/git/{id}/deploy", rt.authed(rt.gitDeployNow, routeOpts{}))
	m.HandleFunc("POST /api/v1/hooks/git/{id}", rt.gitHook)

	// Node.js applications, backups, scheduled jobs
	m.HandleFunc("GET /api/v1/apps", rt.authed(rt.appList, routeOpts{}))
	m.HandleFunc("POST /api/v1/apps", rt.authed(rt.appCreate, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/apps/{id}", rt.authed(rt.appUpdate, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/apps/{id}", rt.authed(rt.appDelete, routeOpts{}))
	for _, op := range []string{"start", "stop", "restart", "install", "logs"} {
		m.HandleFunc("POST /api/v1/apps/{id}/"+op, rt.authed(rt.appAction(op), routeOpts{}))
	}
	m.HandleFunc("GET /api/v1/backups", rt.authed(rt.backupList, routeOpts{}))
	m.HandleFunc("POST /api/v1/backups", rt.authed(rt.backupCreate, routeOpts{}))
	m.HandleFunc("PUT /api/v1/backups/schedule", rt.authed(rt.backupSchedulePut, routeOpts{}))
	m.HandleFunc("POST /api/v1/backups/{id}/restore", rt.authed(rt.backupRestore, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/backups/{id}", rt.authed(rt.backupDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/cron-jobs", rt.authed(rt.cronList, routeOpts{}))
	m.HandleFunc("POST /api/v1/cron-jobs", rt.authed(rt.cronCreate, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/cron-jobs/{id}", rt.authed(rt.cronUpdate, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/cron-jobs/{id}", rt.authed(rt.cronDelete, routeOpts{}))

	// FTP / SSH
	m.HandleFunc("GET /api/v1/ftp-accounts", rt.authed(rt.ftpList, routeOpts{}))
	m.HandleFunc("POST /api/v1/ftp-accounts", rt.authed(rt.ftpCreate, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/ftp-accounts/{id}", rt.authed(rt.ftpPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/ftp-accounts/{id}", rt.authed(rt.ftpDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/ssh-keys", rt.authed(rt.sshList, routeOpts{}))
	m.HandleFunc("POST /api/v1/ssh-keys", rt.authed(rt.sshAdd, routeOpts{}))
	m.HandleFunc("POST /api/v1/ssh-keys/generate", rt.authed(rt.sshGenerate, routeOpts{cookieOnly: true}))
	m.HandleFunc("PATCH /api/v1/ssh-keys/{id}", rt.authed(rt.sshToggle, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/ssh-keys/{id}", rt.authed(rt.sshDelete, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/accounts/{id}/shell", rt.authed(rt.shellSet, routeOpts{}))

	// e-mail
	m.HandleFunc("GET /api/v1/mail", rt.authed(rt.mailOverview, routeOpts{}))
	m.HandleFunc("POST /api/v1/mail/domains/{id}", rt.authed(rt.mailDomainOn, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/mail/domains/{id}", rt.authed(rt.mailDomainOff, routeOpts{}))
	m.HandleFunc("POST /api/v1/mail/mailboxes", rt.authed(rt.mailboxCreate, routeOpts{}))
	m.HandleFunc("PATCH /api/v1/mail/mailboxes/{id}", rt.authed(rt.mailboxPatch, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/mail/mailboxes/{id}", rt.authed(rt.mailboxDelete, routeOpts{}))
	m.HandleFunc("GET /api/v1/mail/features", rt.authed(rt.mailFeatureList, routeOpts{}))
	m.HandleFunc("PUT /api/v1/mail/domains/{id}/forwarders/{local}", rt.authed(rt.forwarderPut, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/mail/domains/{id}/forwarders/{local}", rt.authed(rt.forwarderDelete, routeOpts{}))
	m.HandleFunc("PUT /api/v1/mail/domains/{id}/lists/{local}", rt.authed(rt.listPut, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/mail/domains/{id}/lists/{local}", rt.authed(rt.listDelete, routeOpts{}))
	m.HandleFunc("PUT /api/v1/mail/domains/{id}/replies/{kind}/{local}", rt.authed(rt.replyPut, routeOpts{}))
	m.HandleFunc("DELETE /api/v1/mail/domains/{id}/replies/{kind}/{local}", rt.authed(rt.replyDelete, routeOpts{}))
	m.HandleFunc("PUT /api/v1/mail/domains/{id}/spam", rt.authed(rt.spamPut, routeOpts{}))
	m.HandleFunc("POST /api/v1/server/mail/upgrade", rt.authed(rt.serverMailUpgrade, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/mail/mailboxes/{id}/webmail", rt.authed(rt.mailboxWebmail, routeOpts{cookieOnly: true}))

	// server administration
	m.HandleFunc("GET /api/v1/server/mail", rt.authed(rt.serverMail, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/mail/install", rt.authed(rt.serverMailInstall, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/webmail", rt.authed(rt.serverWebmail, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/webmail/install", rt.authed(rt.serverWebmailInstall, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/php", rt.authed(rt.serverPHP, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/php/install", rt.authed(rt.serverPHPInstall, routeOpts{cookieOnly: true}))
	m.HandleFunc("PUT /api/v1/server/php/default", rt.authed(rt.serverPHPDefault, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/update", rt.authed(rt.updateCheck, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/update", rt.authed(rt.updateApply, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/names", rt.authed(rt.serverNamesGet, routeOpts{cookieOnly: true}))
	m.HandleFunc("PUT /api/v1/server/names", rt.authed(rt.serverNamesPut, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/certificate", rt.authed(rt.serverCertGet, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/certificate", rt.authed(rt.serverCertIssue, routeOpts{cookieOnly: true}))
	m.HandleFunc("GET /api/v1/server/firewall", rt.authed(rt.firewallGet, routeOpts{cookieOnly: true}))
	m.HandleFunc("PUT /api/v1/server/firewall", rt.authed(rt.firewallPut, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/server/firewall/confirm", rt.authed(rt.firewallConfirm, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/server/firewall/revert", rt.authed(rt.firewallRevert, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/server/firewall/blocks", rt.authed(rt.ipBlock, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("DELETE /api/v1/server/firewall/blocks", rt.authed(rt.ipUnblock, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("GET /api/v1/server/guards", rt.authed(rt.guardsGet, routeOpts{cookieOnly: true}))
	m.HandleFunc("POST /api/v1/server/guards/install", rt.authed(rt.guardInstall, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("POST /api/v1/server/guards/{tool}/power", rt.authed(rt.guardPower, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("PUT /api/v1/server/guards/fail2ban", rt.authed(rt.fail2banPut, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("PUT /api/v1/server/guards/modsecurity", rt.authed(rt.wafPut, routeOpts{cookieOnly: true, ownerOnly: true}))
	m.HandleFunc("GET /api/v1/server/settings", rt.authed(rt.settingsGet, routeOpts{}))
	m.HandleFunc("PUT /api/v1/server/settings", rt.authed(rt.settingsPut, routeOpts{}))
	m.HandleFunc("GET /api/v1/server/stats", rt.authed(rt.serverStats, routeOpts{}))
	m.HandleFunc("GET /api/v1/server/services", rt.authed(rt.serviceList, routeOpts{}))
	m.HandleFunc("POST /api/v1/server/services/{name}/{op}", rt.authed(rt.serviceControl, routeOpts{}))

	// MCP for AI assistants: the same API, reached with the user's token
	m.HandleFunc("/mcp", rt.mcp)

	// unknown API paths: JSON 404 (not the SPA)
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, 404, "not_found", "Not found", "", nil)
	})
	m.Handle("/", s.uiHandler())
}

// authed authenticates (cookie session or bearer token), enforces listener role rules, CSRF
// and token scopes, then calls fn.
func (rt *router) authed(fn authedFn, o routeOpts) http.HandlerFunc {
	s := rt.s
	return func(w http.ResponseWriter, r *http.Request) {
		p, status, msg := rt.authenticate(r)
		if p == nil {
			writeProblem(w, status, "unauthenticated", "Authentication required", msg, nil)
			return
		}
		if rt.kind == KindUser && p.User.Role != "user" {
			writeProblem(w, 403, "wrong_port", "Forbidden", "administrators and resellers must use the admin port", nil)
			return
		}
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		if p.Token != nil {
			if o.cookieOnly {
				writeProblem(w, 403, "token_not_allowed", "Forbidden", "this endpoint requires an interactive session", nil)
				return
			}
			allowed := tokenAllows(p.Token.Scopes, mutating)
			if o.scope != "" {
				allowed = hasScope(p.Token.Scopes, o.scope)
			}
			if !allowed {
				writeProblem(w, 403, "insufficient_scope", "Forbidden", "token scope does not permit this request", nil)
				return
			}
		} else if mutating {
			if !sameOrigin(r) {
				writeProblem(w, 403, "csrf", "Forbidden", "cross-origin request refused", nil)
				return
			}
			if !crypto.Equal(r.Header.Get("X-CSRF-Token"), p.Session.CSRFSecret) {
				writeProblem(w, 403, "csrf", "Forbidden", "missing or invalid CSRF token", nil)
				return
			}
		}
		if o.ownerOnly && p.Session != nil && p.Session.ImpersonatorID != nil {
			writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
			return
		}
		fn(w, r, p)
		_ = s
	}
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true // non-browser or same-origin GET-like navigations; CSRF header still required
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func hasScope(scopesJSON, want string) bool {
	var scopes []string
	return json.Unmarshal([]byte(scopesJSON), &scopes) == nil && slices.Contains(scopes, want)
}

func tokenAllows(scopesJSON string, mutating bool) bool {
	var scopes []string
	if json.Unmarshal([]byte(scopesJSON), &scopes) != nil {
		return false
	}
	for _, sc := range scopes {
		if sc == "*" || (sc == "write") || (!mutating && sc == "read") {
			return true
		}
	}
	return false
}

func (rt *router) authenticate(r *http.Request) (*principal, int, string) {
	s := rt.s
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || !strings.HasPrefix(tok, "hx_") {
			return nil, 401, "invalid authorization header"
		}
		t, err := s.Store.GetAPITokenByHash(ctx, crypto.SHA256Hex(tok))
		if err != nil {
			return nil, 401, "invalid token"
		}
		if t.ExpiresAt != nil && store.ParseTime(*t.ExpiresAt).Before(time.Now()) {
			return nil, 401, "token expired"
		}
		u, err := s.Store.GetUser(ctx, t.UserID)
		if err != nil || u.Status != "active" {
			return nil, 401, "invalid token"
		}
		s.Store.TouchAPIToken(ctx, t.ID)
		return &principal{User: u, Token: t}, 0, ""
	}
	c, err := r.Cookie(rt.sessionCookie())
	if err != nil || c.Value == "" {
		return nil, 401, "not signed in"
	}
	idHash := crypto.SHA256Hex(c.Value)
	sess, err := s.Store.GetSession(ctx, idHash)
	if err != nil {
		return nil, 401, "session invalid"
	}
	if store.ParseTime(sess.ExpiresAt).Before(time.Now()) {
		_ = s.Store.DeleteSession(ctx, idHash)
		return nil, 401, "session expired"
	}
	u, err := s.Store.GetUser(ctx, sess.UserID)
	if err != nil || u.Status != "active" {
		_ = s.Store.DeleteSession(ctx, idHash)
		return nil, 401, "session invalid"
	}
	if time.Since(store.ParseTime(sess.LastSeenAt)) > time.Minute {
		s.Store.TouchSession(ctx, idHash)
	}
	return &principal{User: u, Session: sess}, 0, ""
}

// audit records a security-relevant event; failures are logged, never silently dropped.
func (s *Server) auditLog(r *http.Request, p *principal, action, targetType, targetID, outcome string, detail map[string]any) {
	if s.Audit == nil {
		return
	}
	e := auditEntry(r, p, action, targetType, targetID, outcome, detail)
	if err := s.Audit.Write(r.Context(), e); err != nil {
		s.Log.Error("audit write failed", "action", action, "err", err)
	}
}

// can wraps policy and writes a denial (and audit row) when refused.
func (rt *router) can(w http.ResponseWriter, r *http.Request, p *principal, act auth.Action, target *store.User) bool {
	if auth.Can(p.User, act, target) {
		return true
	}
	rt.s.auditLog(r, p, string(act), "", "", "denied", nil)
	// For specific targets answer 404 so existence of other tenants' accounts is not revealed.
	if target != nil {
		writeProblem(w, 404, "not_found", "Not found", "", nil)
	} else {
		writeProblem(w, 403, "forbidden", "Forbidden", "you do not have permission for this action", nil)
	}
	return false
}
