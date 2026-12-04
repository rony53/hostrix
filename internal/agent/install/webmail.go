package install

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/mailspec"
)

// ---- Webmail: Ubuntu's Roundcube behind its own nginx server and PHP-FPM pool ----

//go:embed webmail/hostrix_sso.php
var webmailPlugin string

const (
	webmailPort = 2095
	webmailPHP  = "8.3" // the distribution's PHP, which Ubuntu's Roundcube is built for

	roundcubeConf   = "/etc/roundcube/config.inc.php"
	roundcubePlugin = "/var/lib/roundcube/plugins/hostrix_sso"
	webmailVhost    = "/etc/nginx/hostrix.d/00-webmail.conf"
	webmailPins     = "/etc/apt/preferences.d/hostrix-webmail"

	dovecotMain       = "/etc/dovecot/dovecot.conf"
	dovecotWebmail    = "/etc/dovecot/hostrix-webmail.conf"
	dovecotWebmailSQL = "/etc/dovecot/hostrix-webmail-sql.conf.ext"
	dovecotInclude    = "!include_try " + dovecotWebmail
)

var webmailPackageList = []string{"php8.3-fpm", "roundcube-core", "roundcube-sqlite3", "php8.3-sqlite3"}

// Roundcube depends on the "php" meta packages. With a repository for other PHP versions added they
// would point at a newer PHP, and that one's dependencies would bring in Apache.
const webmailPinFile = `# Managed by Hostrix: present only while webmail is being installed.
Package: php php-* roundcube*
Pin: release o=Ubuntu
Pin-Priority: 990
`

// webmailStep is part of "install": webmail comes with e-mail, and "install --force" brings an
// existing webmail up to date. A failure never stops the installation of the panel or e-mail.
func (in *installer) webmailStep(ctx context.Context) error {
	wanted := in.Mail && in.mailReady
	_, err := os.Stat(in.path(webmailVhost))
	if !wanted && (!in.Force || err != nil) {
		return nil
	}
	if !mailspec.PanelInstallSupported(in.plat.ID, in.plat.VersionID) {
		in.p("      webmail is supported on Ubuntu 24.04 only; it was not set up.")
		return nil
	}
	err = in.claimWebmail()
	if errors.Is(err, actions.ErrForeignRoundcube) {
		in.p("      webmail was not set up: %v.", err)
		return nil
	}
	if err == nil && wanted {
		err = in.webmailPackages(ctx)
	}
	if err == nil {
		err = in.webmailConfigure(ctx)
	}
	state, message := "done", ""
	if err != nil {
		state, message = "failed", err.Error()
		in.p("      WARNING: webmail was not set up; e-mail works without it. Try again on the E-mail page.\n%v", err)
	}
	in.webmailReady = err == nil
	return actions.WriteInstallState(in.path(actions.DefaultPaths().MailStateDir), actions.WebmailRecord, state, message)
}

// InstallWebmail adds webmail to a server whose mail server Hostrix set up. Mail keeps working
// when it fails, and it can be run again.
func InstallWebmail(ctx context.Context, o MailOptions) error {
	if !mailspec.PanelInstallSupported(o.Plat.ID, o.Plat.VersionID) {
		return fmt.Errorf("webmail is supported on Ubuntu 24.04 only")
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: Options{Run: o.Run, Root: o.Root, Out: o.Out}, plat: o.Plat, livePanel: true}
	if err := in.requireHostrixMail(); err != nil {
		return err
	}
	if err := in.claimWebmail(); err != nil {
		return err
	}
	cfg, err := config.Load(in.path("/etc/hostrix/hostrix.toml"), true)
	if err != nil {
		return err
	}
	in.cfg = cfg
	// a run that was killed in the middle of apt leaves dpkg unfinished, and apt refuses to go on
	if res, err := o.Run.Run(ctx, execx.Cmd{Bin: "dpkg", Args: []string{"--force-confold", "--configure", "-a"}, Timeout: 15 * time.Minute}); err != nil || res.Code != 0 {
		fmt.Fprintf(o.Out, "WARNING: could not finish earlier package work: %v %s\n", err, res.Stderr)
	}
	res, err := o.Run.Run(ctx, execx.Cmd{Bin: "apt-get", Args: []string{"-o", "DPkg::Lock::Timeout=600", "update"}, Timeout: 15 * time.Minute})
	if err != nil || res.Code != 0 {
		return fmt.Errorf("apt-get update failed: %v %s", fmt.Sprint(err), aptReason(res))
	}
	if err := in.webmailPackages(ctx); err != nil {
		return err
	}
	return in.webmailConfigure(ctx)
}

func (in *installer) requireHostrixMail() error {
	b, err := os.ReadFile(in.path(dovecotMain))
	if err == nil && strings.HasPrefix(string(b), "# Managed by Hostrix") {
		if _, err = os.Stat(in.path(actions.DefaultPaths().MailDB)); err == nil {
			return nil
		}
	}
	return fmt.Errorf("webmail needs the mail server that Hostrix sets up; install that first")
}

// claimWebmail refuses a Roundcube somebody else set up, and otherwise leaves the mark that
// Hostrix has started on webmail. It comes before anything that touches the package.
func (in *installer) claimWebmail() error {
	dir := in.path(actions.DefaultPaths().WebmailDir)
	if err := actions.ForeignRoundcube(in.path(roundcubeConf), dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o755)
}

func (in *installer) webmailPackages(ctx context.Context) error {
	preseed := "roundcube-core roundcube/dbconfig-install boolean false\n"
	if res, err := in.Run.Run(ctx, execx.Cmd{Bin: "debconf-set-selections", Stdin: strings.NewReader(preseed)}); err != nil || res.Code != 0 {
		return fmt.Errorf("debconf preseed failed: %v %s", fmt.Sprint(err), res.Stderr)
	}
	pins := in.path(webmailPins)
	if err := os.MkdirAll(filepath.Dir(pins), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(pins, []byte(webmailPinFile), 0o644); err != nil {
		return err
	}
	defer func() { _ = os.Remove(pins) }()
	args := append([]string{"-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold",
		"install", "-y", "--no-install-recommends", "--no-remove"}, webmailPackageList...)
	res, err := in.Run.Run(ctx, execx.Cmd{Bin: "apt-get", Args: args, Timeout: 15 * time.Minute})
	if err != nil || res.Code != 0 {
		return fmt.Errorf("webmail packages could not be installed: %v %s", fmt.Sprint(err), aptReason(res))
	}
	return nil
}

// keepFiles remembers files and returns a function that puts them back as they were.
func (in *installer) keepFiles(paths ...string) (func(), error) {
	var undo []func()
	for _, path := range paths {
		p := in.path(path)
		old, err := os.ReadFile(p)
		switch {
		case os.IsNotExist(err):
			undo = append(undo, func() { _ = os.Remove(p) })
		case err != nil:
			return nil, err
		default:
			undo = append(undo, func() { _ = os.WriteFile(p, old, 0o644) }) // an existing file keeps its mode
		}
	}
	return func() {
		for _, u := range undo {
			u()
		}
	}, nil
}

func (in *installer) webmailConfigure(ctx context.Context) error {
	if err := in.requireHostrixMail(); err != nil {
		return err
	}
	paths := actions.DefaultPaths()
	user, dir := paths.WebmailUser, filepath.ToSlash(paths.WebmailDir)
	if err := in.ensureSystemUser(ctx, user); err != nil {
		return err
	}
	ids, err := in.lookupIDs(user)
	if err != nil {
		return err
	}
	uid, gid := ids[0], ids[1]
	// root writes only into folders it owns; what webmail writes lies in folders of its own
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{dir, 0o755, 0, 0},
		{dir + "/db", 0o700, uid, gid},
		{dir + "/sso", 0o700, uid, gid},
		{dir + "/sessions", 0o700, uid, gid},
		{dir + "/temp", 0o700, uid, gid},
		{dir + "/logs", 0o700, uid, gid},
		{roundcubePlugin, 0o755, 0, 0},
	} {
		p := in.path(d.path)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
		if err := in.own(p, d.uid, d.gid); err != nil {
			return err
		}
	}
	key, err := in.webmailKey(dir + "/des.key")
	if err != nil {
		return err
	}
	if err := in.write(roundcubePlugin+"/hostrix_sso.php", webmailPlugin, 0o644, 0, 0); err != nil {
		return err
	}
	if err := in.write(roundcubeConf, roundcubeSettings(dir, key), 0o640, 0, gid); err != nil {
		return err
	}
	// creates the database on the first run and upgrades it later; never as root, because the
	// database lies in a folder webmail controls
	res, err := in.Run.Run(ctx, execx.Cmd{Bin: "systemd-run", Timeout: 5 * time.Minute, Args: []string{
		"--wait", "--pipe", "--collect", "--quiet", "--uid=" + user, "--gid=" + user,
		"/usr/bin/php" + webmailPHP, "/usr/share/roundcube/bin/updatedb.sh", "--dir=/usr/share/roundcube/SQL", "--package=roundcube"}})
	if err != nil || res.Code != 0 {
		return fmt.Errorf("the webmail database could not be set up: %v %s", fmt.Sprint(err), strings.TrimSpace(res.Stderr+res.Stdout))
	}
	if err := in.webmailPool(ctx, user, dir); err != nil {
		return err
	}
	if err := in.repairMailFilter(ctx); err != nil {
		return fmt.Errorf("rspamd: %w", err)
	}
	if err := in.webmailDovecot(ctx); err != nil {
		return fmt.Errorf("dovecot: %w", err)
	}
	return in.webmailNginx(ctx)
}

// webmailKey returns the key Roundcube encrypts session passwords with, creating it once.
func (in *installer) webmailKey(path string) (string, error) {
	b, err := os.ReadFile(in.path(path))
	if err == nil && len(b) == 24 {
		return string(b), nil
	}
	if err == nil {
		return "", fmt.Errorf("%s is damaged; remove it to create a new one", path)
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	key := crypto.RandomToken(32)[:24]
	return key, in.write(path, key, 0o400, 0, 0)
}

func roundcubeSettings(dir, key string) string {
	return fmt.Sprintf(`<?php
// Managed by Hostrix: changes are overwritten.
$config = [];
$config['db_dsnw'] = 'sqlite:///%[1]s/db/roundcube.db?mode=0600';
$config['des_key'] = '%[2]s';
$config['temp_dir'] = '%[1]s/temp';
$config['log_driver'] = 'file';
$config['log_dir'] = '%[1]s/logs';
$config['imap_host'] = 'localhost:143';
$config['smtp_host'] = 'tls://localhost:587';
$config['smtp_user'] = '%%u';
$config['smtp_pass'] = '%%p';
// both connections stay on this machine, where the certificate cannot name "localhost"
$config['imap_conn_options'] = $config['smtp_conn_options'] =
    ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]];
$config['login_rate_limit'] = 5;
$config['login_lc'] = 2;
$config['session_lifetime'] = 30;
$config['use_https'] = true;
$config['enable_installer'] = false;
$config['product_name'] = 'Webmail';
$config['support_url'] = '';
$config['plugins'] = ['hostrix_sso'];
`, dir, key)
}

func webmailPoolConf(webUser, user, dir string) string {
	return fmt.Sprintf(`; Managed by Hostrix: webmail runs as its own unprivileged user.
[%[2]s]
user = %[2]s
group = %[2]s
listen = /run/php/%[2]s.sock
listen.owner = %[1]s
listen.group = %[1]s
listen.mode = 0660
pm = ondemand
pm.max_children = 16
pm.process_idle_timeout = 30s
php_admin_value[open_basedir] = /var/lib/roundcube:/usr/share/roundcube:/etc/roundcube:%[3]s:/usr/share/php:/usr/share/javascript:/usr/share/nodejs:/etc/mime.types
php_admin_value[session.save_path] = %[3]s/sessions
php_admin_value[upload_tmp_dir] = %[3]s/temp
php_admin_value[sys_temp_dir] = %[3]s/temp
php_admin_value[upload_max_filesize] = 25M
php_admin_value[post_max_size] = 30M
php_admin_value[memory_limit] = 256M
php_admin_value[expose_php] = off
php_admin_flag[allow_url_include] = off
`, webUser, user, dir)
}

func (in *installer) webUser() string {
	if in.plat.WebUser != "" {
		return in.plat.WebUser
	}
	return "www-data"
}

// webmailPool adds the pool to PHP 8.3. A pool PHP rejects would stop every site on that version,
// so it is checked before PHP is reloaded.
func (in *installer) webmailPool(ctx context.Context, user, dir string) error {
	pool := filepath.ToSlash(filepath.Join(in.plat.PHPPoolDir(webmailPHP), user+".conf"))
	restore, err := in.keepFiles(pool)
	if err != nil {
		return err
	}
	if err := in.write(pool, webmailPoolConf(in.webUser(), user, dir), 0o644, 0, 0); err != nil {
		return err
	}
	if err := in.run(ctx, in.plat.PHPBin(webmailPHP), "-t"); err != nil {
		restore()
		return err
	}
	unit := in.plat.PHPService(webmailPHP)
	if err := in.run(ctx, "systemctl", "enable", unit); err != nil {
		restore()
		return err
	}
	if err := in.run(ctx, "systemctl", "reload-or-restart", unit); err != nil {
		restore()
		_ = in.run(context.WithoutCancel(ctx), "systemctl", "reload-or-restart", unit)
		return err
	}
	return nil
}

// repairMailFilter corrects the filter settings of mail servers set up by earlier versions, whose
// proxy handed every message to a worker that is switched off.
func (in *installer) repairMailFilter(ctx context.Context) error {
	const path = "/etc/rspamd/local.d/worker-proxy.inc"
	b, err := os.ReadFile(in.path(path))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(b), "# Managed by Hostrix") || strings.Contains(string(b), "self_scan") {
		return nil
	}
	restore, err := in.keepFiles(path)
	if err != nil {
		return err
	}
	if err := in.write(path, rspamdFiles()["worker-proxy.inc"], 0o644, 0, 0); err != nil {
		return err
	}
	if err := in.run(ctx, "rspamadm", "configtest"); err != nil {
		restore()
		return err
	}
	if err := in.run(ctx, "systemctl", "restart", "rspamd.service"); err != nil {
		restore()
		_ = in.run(context.WithoutCancel(ctx), "systemctl", "restart", "rspamd.service")
		return err
	}
	return nil
}

// The temporary passwords of one-click sign-in: a second password source that Dovecot accepts
// from this machine only.
func webmailSQL(db string) string {
	return `# Managed by Hostrix
driver = sqlite
connect = ` + db + `
password_query = SELECT m.address AS user, w.password, '127.0.0.1,::1' AS allow_nets FROM webmail_logins w JOIN mailboxes m ON m.address = w.address WHERE m.address = '%u' AND m.login = 1 AND w.expires > CAST(strftime('%%s','now') AS INTEGER)
`
}

// webmailDovecot adds the second password source to a working mail server, and puts the previous
// settings back if Dovecot rejects the result.
func (in *installer) webmailDovecot(ctx context.Context) error {
	db := actions.DefaultPaths().MailDB
	if err := actions.InitMailDB(in.path(db)); err != nil { // older servers lack the table
		return err
	}
	restore, err := in.keepFiles(dovecotMain, dovecotWebmail, dovecotWebmailSQL)
	if err != nil {
		return err
	}
	apply := func() error {
		if err := in.write(dovecotWebmailSQL, webmailSQL(filepath.ToSlash(db)), 0o644, 0, 0); err != nil {
			return err
		}
		conf := "# Managed by Hostrix: one-click sign-in to webmail\npassdb {\n  driver = sql\n  args = " + dovecotWebmailSQL + "\n}\n"
		if err := in.write(dovecotWebmail, conf, 0o644, 0, 0); err != nil {
			return err
		}
		main, err := os.ReadFile(in.path(dovecotMain))
		if err != nil {
			return err
		}
		if !strings.Contains(string(main), dovecotInclude) {
			if err := os.WriteFile(in.path(dovecotMain), append(main, "\n"+dovecotInclude+"\n"...), 0o644); err != nil {
				return err
			}
		}
		if err := in.run(ctx, "doveconf", "-n"); err != nil {
			return err
		}
		return in.run(ctx, "systemctl", "reload-or-restart", "dovecot.service")
	}
	if err := apply(); err != nil {
		restore()
		_ = in.run(context.WithoutCancel(ctx), "systemctl", "reload-or-restart", "dovecot.service")
		return err
	}
	return nil
}

// Cookies ignore ports, so the browser also sends the panel's session cookies here. Only
// Roundcube's own two cookies are handed to its PHP.
const webmailVhostConf = `# Managed by Hostrix: webmail on its own port.
map $cookie_roundcube_sessid $hostrix_wm_sid {
    ""      "";
    default "roundcube_sessid=$cookie_roundcube_sessid; ";
}
map $cookie_roundcube_sessauth $hostrix_wm_auth {
    ""      "";
    default "roundcube_sessauth=$cookie_roundcube_sessauth";
}
# sign-in attempts are limited strictly, other posts generously
map "$request_method:$arg__task" $hostrix_webmail_login {
    default          "";
    "~^POST:(login)?$" $binary_remote_addr;
}
map $request_method $hostrix_webmail_post {
    default "";
    POST    $binary_remote_addr;
}
limit_req_zone $hostrix_webmail_login zone=hostrix_webmail_login:10m rate=10r/m;
limit_req_zone $hostrix_webmail_post zone=hostrix_webmail_post:10m rate=5r/s;

server {
    listen %[1]d ssl http2;
    listen [::]:%[1]d ssl http2;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate %[2]s;
    ssl_certificate_key %[3]s;
    error_page 497 =307 https://$http_host$request_uri; # plain http:// on this port
    root /var/lib/roundcube/public_html;
    index index.php;
    client_max_body_size 30m;
    limit_req_status 429;
    add_header Referrer-Policy same-origin always;
    add_header X-Content-Type-Options nosniff always;

    location = /index.php {
        limit_req zone=hostrix_webmail_login burst=10 nodelay;
        limit_req zone=hostrix_webmail_post burst=50 nodelay;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root/index.php;
        fastcgi_param HTTP_COOKIE "$hostrix_wm_sid$hostrix_wm_auth";
        fastcgi_pass unix:/run/php/hostrix-webmail.sock;
        fastcgi_read_timeout 120s;
    }
    location ~ ^/(config|temp|logs|SQL|bin|installer)(/|$) { deny all; }
    location ~ /\. { deny all; }
    location ~ \.php$ { deny all; }
    location ~ ^/plugins/.*(\.inc|\.dist|\.sql)$ { deny all; }
    location / { try_files $uri $uri/ =404; }
}
`

// webmailNginx publishes webmail. A configuration nginx rejects must not stay: it would block
// every later change to any website.
func (in *installer) webmailNginx(ctx context.Context) error {
	restore, err := in.keepFiles(webmailVhost)
	if err != nil {
		return err
	}
	if err := in.write(webmailVhost, fmt.Sprintf(webmailVhostConf, webmailPort, in.cfg.API.TLSCert, in.cfg.API.TLSKey), 0o644, 0, 0); err != nil {
		return err
	}
	if err := in.run(ctx, "nginx", "-t"); err != nil {
		restore()
		return err
	}
	if err := in.run(ctx, "systemctl", "reload-or-restart", "nginx.service"); err != nil {
		restore()
		return err
	}
	return nil
}
