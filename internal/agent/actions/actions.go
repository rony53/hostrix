// Package actions contains the agent's whitelist of operations. Every action decodes its
// arguments strictly, re-validates them, serialises on a resource lock and rolls back on failure.
package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ronbd/ronbd/internal/agent/execx"
	"github.com/ronbd/ronbd/internal/agent/mdb"
	"github.com/ronbd/ronbd/internal/agent/platform"
	"github.com/ronbd/ronbd/internal/agent/txn"
	"github.com/ronbd/ronbd/internal/proto"
	"github.com/ronbd/ronbd/internal/selfupdate"
	"github.com/ronbd/ronbd/internal/validate"
)

// Paths are overridable so tests can run against temp directories.
type Paths struct {
	HomeBase    string // /home
	SystemdDir  string // /etc/systemd/system
	VhostDir    string // /etc/nginx/ronbd.d
	CertDir     string // /etc/ronbd/certs
	HtpasswdDir string // /etc/nginx/ronbd-auth
	LogDir      string // /var/log/ronbd-web
	AcmeWebroot string // /var/lib/ronbd/acme-webroot
	Root        string // filesystem root prefix for PHP discovery ("" in production)

	// Phase 4
	PMADir         string // /var/lib/ronbd/pma  (single-sign-on tokens for phpMyAdmin)
	PMAUser        string // ronbd-pma
	MariaDBConfDir string // /etc/mysql/mariadb.conf.d
	PDNSConfDir    string // /etc/powerdns/pdns.d
	PDNSAPI        string // http://127.0.0.1:8081
	PDNSKeyFile    string // /etc/ronbd/pdns-api.key
	FTPPasswd      string // /etc/pure-ftpd/pureftpd.passwd
	FTPPDB         string // /etc/pure-ftpd/pureftpd.pdb
	SSHKeysDir     string // /etc/ssh/ronbd-keys
	SFTPRoot       string // /srv/ronbd-sftp

	CronDir string // /var/lib/ronbd-cron: job scripts
	AppDir  string // /var/lib/ronbd-apps: application environment files
	GitDir  string // /var/lib/ronbd-git: deploy keys

	// Phase 5
	MailDB        string // /var/lib/ronbd-mail/mail.db: what postfix and dovecot read
	DKIMDir       string // /var/lib/ronbd-mail/dkim: signing keys read by rspamd
	ReplyDir      string // automatic replies, read by the reply program
	SieveDir      string // delivery filters, read by dovecot
	MailFeatures  string // present once the mail server is set up for forwarders, replies, filters and lists
	ReplyStateDir string // when the reply program last answered each sender

	WebmailDir  string // /var/lib/ronbd-webmail (root owned): Roundcube's database, key and sign-in tokens
	WebmailUser string // ronbd-webmail

	FirewallDir  string // /var/lib/ronbd-firewall (root only): rules, blocks and pending changes
	FirewallFile string // /etc/ronbd/firewall.nft: loaded at boot
	GuardDir     string // /var/lib/ronbd-guard (root only): settings and install progress of the guards

	// Self-update
	PHPStateDir string // /var/lib/ronbd-php (root only, outside the API user's directory): PHP install progress

	MailStateDir string // /var/lib/ronbd-mail-setup (root only): progress of a mail server install

	PanelCert  string // certificate of the panel, phpMyAdmin and webmail
	PanelKey   string
	FTPCert    string // key and certificate of the FTP server
	MailTLSDir string // tls.crt and tls.key of Postfix and Dovecot

	UpdateURL string // releases page of the project repository
	UpdateDir string // /var/lib/ronbd/updates (root only)
	BinDir    string // /usr/local/ronbd/bin
}

func DefaultPaths() Paths {
	return Paths{HomeBase: "/home", SystemdDir: "/etc/systemd/system", VhostDir: "/etc/nginx/ronbd.d", //nolint:gosec // G101: file system paths, not credentials
		// htpasswd files live under /etc/nginx because nginx workers (not root) read them per request and
		// /etc/ronbd is closed to the web user; certificates are read by the nginx master only.
		CertDir: "/etc/ronbd/certs", HtpasswdDir: "/etc/nginx/ronbd-auth", LogDir: "/var/log/ronbd-web",
		AcmeWebroot: "/var/lib/ronbd/acme-webroot",
		PMADir:      "/var/lib/ronbd/pma", PMAUser: "ronbd-pma", MariaDBConfDir: "/etc/mysql/mariadb.conf.d",
		PDNSConfDir: "/etc/powerdns/pdns.d", PDNSAPI: "http://127.0.0.1:8081", PDNSKeyFile: "/etc/ronbd/pdns-api.key",
		FTPPasswd: "/etc/pure-ftpd/pureftpd.passwd", FTPPDB: "/etc/pure-ftpd/pureftpd.pdb",
		SSHKeysDir: "/etc/ssh/ronbd-keys", SFTPRoot: "/srv/ronbd-sftp",
		CronDir: "/var/lib/ronbd-cron", AppDir: "/var/lib/ronbd-apps", GitDir: "/var/lib/ronbd-git",
		MailDB: "/var/lib/ronbd-mail/mail.db", DKIMDir: "/var/lib/ronbd-mail/dkim",
		ReplyDir: "/var/lib/ronbd-mail/replies", SieveDir: "/var/lib/ronbd-mail/sieve", MailFeatures: "/var/lib/ronbd-mail/features",
		ReplyStateDir: "/var/lib/ronbd-reply",
		WebmailDir:    "/var/lib/ronbd-webmail", WebmailUser: "ronbd-webmail",
		PanelCert: "/etc/ronbd/tls/panel.crt", PanelKey: "/etc/ronbd/tls/panel.key",
		FTPCert: "/etc/ssl/private/pure-ftpd.pem", MailTLSDir: "/etc/ronbd/mail",
		FirewallDir: "/var/lib/ronbd-firewall", FirewallFile: "/etc/ronbd/firewall.nft", GuardDir: "/var/lib/ronbd-guard",
		PHPStateDir: "/var/lib/ronbd-php", MailStateDir: "/var/lib/ronbd-mail-setup", UpdateURL: selfupdate.DefaultBaseURL, UpdateDir: "/var/lib/ronbd/updates", BinDir: "/usr/local/ronbd/bin"}
}

// HelperFunc runs a file-manager request as the tenant uid and returns the helper's stdout.
type HelperFunc func(ctx context.Context, uid, gid uint32, in []byte, timeout time.Duration) ([]byte, string, error)

// Env is everything an action may touch. Nothing else is reachable from an action.
type Env struct {
	Run     execx.Runner
	Paths   Paths
	Plat    platform.Info
	Locks   *txn.Locks
	Journal *txn.Journal
	Chown   func(path string, uid, gid int) error
	FChown  func(f *os.File, uid, gid int) error // chown by handle, for files in tenant-writable folders
	// RootChown changes ownership inside a tenant-controlled tree without following symlinks.
	RootChown func(r *os.Root, name string, uid, gid int) error
	Helper    HelperFunc
	SQL       SQLClient
	HTTP      HTTPDoer // PowerDNS API client (fake in tests)

	Download HTTPDoer // release downloads (fake in tests)
	Signers  string   // OpenSSH allowed_signers for releases, compiled in

	AdminPort, UserPort int // the panel's own ports: the firewall must keep them reachable

	fsMu    sync.Mutex
	fsSlots map[string]chan struct{}
}

// NewEnv builds a production Env.
func NewEnv(plat platform.Info, journal *txn.Journal) *Env {
	return &Env{Run: execx.OS{}, Paths: DefaultPaths(), Plat: plat, Locks: &txn.Locks{}, Journal: journal, Chown: os.Chown, FChown: (*os.File).Chown, RootChown: (*os.Root).Lchown,
		SQL: &mdb.Client{}, HTTP: &http.Client{Timeout: 30 * time.Second},
		Signers: selfupdate.Signers(), Download: &http.Client{Timeout: 100 * time.Second,
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				if r.URL.Scheme != "https" || len(via) > 5 {
					return errors.New("refusing redirect")
				}
				return nil
			}},
		Helper: func(ctx context.Context, uid, gid uint32, in []byte, timeout time.Duration) ([]byte, string, error) {
			return execx.RunAsUser(ctx, uid, gid, in, timeout, 2<<20)
		}}
}

type actorKey struct{}

// actorFrom returns the actor asserted by the API for the current request.
func actorFrom(ctx context.Context) proto.Actor {
	a, _ := ctx.Value(actorKey{}).(proto.Actor)
	return a
}

// Handler implements one action.
type Handler func(ctx context.Context, e *Env, args json.RawMessage) (any, error)

// Spec binds a handler to the minimum role the agent insists on (defense in depth; the API
// performs the real authorisation).
type Spec struct {
	Handler Handler
	MinRole string // admin | reseller | user
}

var roleRank = map[string]int{"user": 1, "reseller": 2, "admin": 3}

// Registry is the closed set of agent actions.
func Registry() map[string]Spec {
	return map[string]Spec{
		proto.ActPing:             {ping, "user"},
		proto.ActAccountCreate:    {accountCreate, "reseller"},
		proto.ActAccountSuspend:   {accountSuspend, "reseller"},
		proto.ActAccountUnsuspend: {accountUnsuspend, "reseller"},
		proto.ActAccountDelete:    {accountDelete, "reseller"},
		proto.ActAccountLimits:    {accountLimits, "reseller"},
		proto.ActServiceStatus:    {serviceStatus, "admin"},
		proto.ActServiceControl:   {serviceControl, "admin"},
		proto.ActDomainApply:      {domainApply, "user"},
		proto.ActDomainRemove:     {domainRemove, "user"},
		proto.ActCertInstall:      {certInstall, "user"},
		proto.ActCertRemove:       {certRemove, "user"},
		proto.ActPHPVersions:      {phpVersions, "user"},
		proto.ActFixPerms:         {fixPerms, "user"},
		proto.ActFS:               {fsExec, "user"},
		proto.ActUsageCollect:     {usageCollect, "user"},

		proto.ActDBCreate:    {dbCreate, "user"},
		proto.ActDBDrop:      {dbDrop, "user"},
		proto.ActDBUserApply: {dbUserApply, "user"},
		proto.ActDBUserDrop:  {dbUserDrop, "user"},
		proto.ActDBGrants:    {dbGrants, "user"},
		proto.ActDBStats:     {dbStats, "user"},
		proto.ActDBMaintain:  {dbMaintain, "user"},
		proto.ActDBDump:      {dbDump, "user"},
		proto.ActDBImport:    {dbImport, "user"},
		proto.ActDBDetails:   {dbDetails, "user"},
		proto.ActDBSSO:       {dbSSO, "user"},
		proto.ActDBRemote:    {dbRemote, "admin"},

		proto.ActDNSZoneApply:  {dnsZoneApply, "user"},
		proto.ActDNSZoneRemove: {dnsZoneRemove, "user"},
		proto.ActDNSACME:       {dnsACME, "user"},
		proto.ActDNSCluster:    {dnsCluster, "admin"},

		proto.ActFTPSync:    {ftpSync, "user"},
		proto.ActCronSync:   {cronSync, "user"},
		proto.ActAppSync:    {appSync, "user"},
		proto.ActAppControl: {appControl, "user"},
		proto.ActGitDeploy:  {gitDeploy, "user"},
		proto.ActGitRemove:  {gitRemove, "user"},
		proto.ActSSHSync:    {sshSync, "user"},
		proto.ActMailSync:   {mailSync, "user"},
		// any signed-in user: the panel only learns whether e-mail became available
		proto.ActMailStatus:   {mailStatus, "user"},
		proto.ActMailInstall:  {mailInstallStart, "admin"},
		proto.ActMailUpgrade:  {mailUpgradeStart, "admin"},
		proto.ActWebmailLogin: {webmailLogin, "user"},
		// like mail.status: users only learn whether webmail became available
		proto.ActWebmailStatus:  {webmailStatus, "user"},
		proto.ActWebmailInstall: {webmailInstallStart, "admin"},

		proto.ActPHPCatalog: {phpCatalog, "admin"},
		proto.ActPHPInstall: {phpInstall, "admin"},

		proto.ActHostnameGet: {hostnameGet, "admin"},
		proto.ActHostnameSet: {hostnameSet, "admin"},

		proto.ActServerCertInfo:    {serverCertInfo, "admin"},
		proto.ActServerCertInstall: {serverCertInstall, "admin"},

		proto.ActFirewallStatus:  {firewallStatus, "admin"},
		proto.ActFirewallSet:     {firewallSet, "admin"},
		proto.ActFirewallConfirm: {firewallKeep, "admin"},
		proto.ActFirewallRevert:  {firewallUndo, "admin"},
		proto.ActFirewallBlock:   {firewallBlock, "admin"},
		proto.ActFirewallUnblock: {firewallUnblock, "admin"},

		proto.ActGuardStatus:  {guardStatusAction, "admin"},
		proto.ActGuardInstall: {guardInstall, "admin"},
		proto.ActGuardControl: {guardControl, "admin"},
		proto.ActFail2banSet:  {fail2banSet, "admin"},
		proto.ActWAFSet:       {wafSet, "admin"},
		proto.ActWAFState:     {wafState, "user"},

		proto.ActUpdateCheck: {updateCheck, "admin"},
		proto.ActUpdateApply: {updateApply, "admin"},
	}
}

// Dispatch executes a verified request and converts the outcome into a Response.
func Dispatch(ctx context.Context, e *Env, reg map[string]Spec, req *proto.Request) proto.Response {
	resp := proto.Response{ID: req.ID}
	spec, ok := reg[req.Action]
	if !ok {
		resp.Error = &proto.Error{Code: proto.CodeUnknown, Message: "unknown action"}
		return resp
	}
	if roleRank[req.Actor.Role] < roleRank[spec.MinRole] {
		resp.Error = &proto.Error{Code: proto.CodeForbidden, Message: "role not permitted for this action"}
		return resp
	}
	out, err := spec.Handler(context.WithValue(ctx, actorKey{}, req.Actor), e, req.Args)
	if err != nil {
		var pe *proto.Error
		if errors.As(err, &pe) {
			resp.Error = pe
		} else if errors.Is(err, validate.ErrInvalid) {
			resp.Error = &proto.Error{Code: proto.CodeInvalid, Message: err.Error()}
		} else {
			resp.Error = &proto.Error{Code: proto.CodeInternal, Message: "action failed", Detail: err.Error()}
		}
		return resp
	}
	b, err := json.Marshal(out)
	if err != nil {
		resp.Error = &proto.Error{Code: proto.CodeInternal, Message: "encode result"}
		return resp
	}
	resp.OK, resp.Result = true, b
	return resp
}

func perr(code, format string, a ...any) *proto.Error {
	return &proto.Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// decode strictly parses args (unknown fields rejected, trailing data rejected).
func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: missing arguments", validate.ErrInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", validate.ErrInvalid, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", validate.ErrInvalid)
	}
	return nil
}

// run executes a command and turns non-zero exit into an error carrying stderr.
func (e *Env) run(ctx context.Context, bin string, args ...string) (execx.Result, error) {
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: bin, Args: args})
	if err != nil {
		return res, err
	}
	if res.Code != 0 {
		return res, fmt.Errorf("%s failed (exit %d): %s", bin, res.Code, strings.TrimSpace(res.Stderr))
	}
	return res, nil
}

func ping(ctx context.Context, e *Env, args json.RawMessage) (any, error) {
	return map[string]string{"pong": "ok", "os": e.Plat.ID}, nil
}
