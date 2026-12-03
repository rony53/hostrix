package install

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/config"
)

const include = "!include_try /etc/dovecot/hostrix-webmail.conf"

// a server on which Hostrix set up mail before webmail existed
func mailRoot(t *testing.T) (root, dovecot string) {
	t.Helper()
	root = t.TempDir()
	db := filepath.Join(root, actions.DefaultPaths().MailDB)
	if err := os.MkdirAll(filepath.Dir(db), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := actions.InitMailDB(db); err != nil {
		t.Fatal(err)
	}
	dovecot = strings.ReplaceAll(dovecotConf("panel.test"), include+"\n", "")
	putIn(t, root, "/etc/dovecot/dovecot.conf", dovecot)
	return root, dovecot
}

func putIn(t *testing.T, root, path, body string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readIn(t *testing.T, root, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gone(root, path string) bool {
	_, err := os.Lstat(filepath.Join(root, path))
	return os.IsNotExist(err)
}

const webUID, webGID = 990, 991

func webInstaller(f execx.Runner, root string, owners map[string][2]int) *installer {
	return &installer{
		Options: Options{Run: f, Root: root, Out: &bytes.Buffer{}}, cfg: config.Default(), plat: noble, host: "panel.test",
		lookup: func(string) ([2]int, error) { return [2]int{webUID, webGID}, nil },
		chown: func(p string, uid, gid int) error {
			if owners != nil {
				owners[strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(root))] = [2]int{uid, gid}
			}
			return nil
		},
	}
}

func TestWebmailConfigKeepsKeyAndDatabaseOnRerun(t *testing.T) {
	root, _ := mailRoot(t)
	f, owners := &aptFake{}, map[string][2]int{}
	in := webInstaller(f, root, owners)
	if err := in.webmailConfigure(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := readIn(t, root, "/var/lib/hostrix-webmail/des.key")
	if len(key) != 24 || !strings.Contains(readIn(t, root, "/etc/roundcube/config.inc.php"), "'"+key+"'") {
		t.Fatalf("key %q not in the settings", key)
	}
	for path, want := range map[string][2]int{
		"/var/lib/hostrix-webmail":          {0, 0},
		"/var/lib/hostrix-webmail/des.key":  {0, 0},
		"/var/lib/hostrix-webmail/db":       {webUID, webGID},
		"/var/lib/hostrix-webmail/sso":      {webUID, webGID},
		"/var/lib/hostrix-webmail/sessions": {webUID, webGID},
		"/etc/roundcube/config.inc.php":     {0, webGID},
	} {
		if got, ok := owners[path]; !ok || got != want {
			t.Errorf("owner of %s = %v, want %v", path, got, want)
		}
	}
	putIn(t, root, "/var/lib/hostrix-webmail/db/roundcube.db", "contacts")
	if err := in.webmailConfigure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if readIn(t, root, "/var/lib/hostrix-webmail/des.key") != key || readIn(t, root, "/var/lib/hostrix-webmail/db/roundcube.db") != "contacts" {
		t.Error("key or database replaced")
	}
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, "updatedb.sh") {
			n++
			if !strings.HasPrefix(c, "systemd-run ") || !strings.Contains(c, "--uid=hostrix-webmail") {
				t.Errorf("the database must not be touched as root: %s", c)
			}
		}
	}
	if n != 2 {
		t.Errorf("updatedb.sh ran %d times", n)
	}
}

func TestWebmailSettings(t *testing.T) {
	root, _ := mailRoot(t)
	if err := webInstaller(&aptFake{}, root, nil).webmailConfigure(context.Background()); err != nil {
		t.Fatal(err)
	}
	conf := readIn(t, root, "/etc/roundcube/config.inc.php")
	for _, want := range []string{"'localhost:143'", "'tls://localhost:587'", "$config['smtp_user'] = '%u';", "$config['smtp_pass'] = '%p';",
		"'login_rate_limit'", "'hostrix_sso'", "$config['enable_installer'] = false;"} {
		if !strings.Contains(conf, want) {
			t.Errorf("settings lack %s", want)
		}
	}
	pool := readIn(t, root, "/etc/php/8.3/fpm/pool.d/hostrix-webmail.conf")
	for _, want := range []string{"user = hostrix-webmail", "/run/php/hostrix-webmail.sock", "open_basedir", "/var/lib/hostrix-webmail/sessions"} {
		if !strings.Contains(pool, want) {
			t.Errorf("pool lacks %s", want)
		}
	}
	if strings.Contains(pool, "/var/lib/hostrix-mail") {
		t.Error("webmail PHP must not reach the mail database")
	}
	plugin := readIn(t, root, "/var/lib/roundcube/plugins/hostrix_sso/hostrix_sso.php")
	for _, want := range []string{"_hostrix_token", "cross-site", "rename(", "'/var/lib/hostrix-webmail/sso/'", "kill_session"} {
		if !strings.Contains(plugin, want) {
			t.Errorf("plugin lacks %s", want)
		}
	}
}

func TestWebmailVhostStripsPanelCookiesAndDeniesInternals(t *testing.T) {
	root, _ := mailRoot(t)
	if err := webInstaller(&aptFake{}, root, nil).webmailConfigure(context.Background()); err != nil {
		t.Fatal(err)
	}
	v := readIn(t, root, "/etc/nginx/hostrix.d/00-webmail.conf")
	for _, want := range []string{
		"listen 2095 ssl", "ssl_certificate /etc/hostrix/tls/panel.crt;",
		"root /var/lib/roundcube/public_html;",
		// only Roundcube's own cookies reach its PHP
		`fastcgi_param HTTP_COOKIE "$hostrix_wm_sid$hostrix_wm_auth";`,
		"(config|temp|logs|SQL|bin|installer)", `location ~ /\. { deny all; }`, `location ~ \.php$ { deny all; }`,
		"limit_req zone=hostrix_webmail_login", `"~^POST:(login)?$"`,
	} {
		if !strings.Contains(v, want) {
			t.Errorf("vhost lacks %q", want)
		}
	}
	if strings.Contains(v, "$http_cookie") || strings.Count(v, "fastcgi_pass") != 1 {
		t.Error("one PHP entry point, never the browser's whole cookie header")
	}
}

func TestDovecotIncludeAddedOnce(t *testing.T) {
	if strings.Count(dovecotConf("panel.test"), include) != 1 {
		t.Error("a new mail server includes the webmail settings")
	}
	root, old := mailRoot(t)
	in := webInstaller(&aptFake{}, root, nil)
	for i := 0; i < 2; i++ {
		if err := in.webmailConfigure(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	got := readIn(t, root, "/etc/dovecot/dovecot.conf")
	if !strings.HasPrefix(got, old) || strings.Count(got, include) != 1 {
		t.Errorf("dovecot.conf:\n%s", got)
	}
	q := readIn(t, root, "/etc/dovecot/hostrix-webmail-sql.conf.ext")
	for _, want := range []string{"'127.0.0.1,::1' AS allow_nets", "m.login = 1", "strftime('%%s','now')", "m.address = '%u'"} {
		if !strings.Contains(q, want) {
			t.Errorf("query lacks %s:\n%s", want, q)
		}
	}
}

func TestWebmailNeedsHostrixMail(t *testing.T) {
	for name, prepare := range map[string]func(string){
		"no mail":           func(string) {},
		"someone's dovecot": func(root string) { putIn(t, root, "/etc/dovecot/dovecot.conf", "protocols = imap\n") },
	} {
		root, f := t.TempDir(), &aptFake{}
		prepare(root)
		err := InstallWebmail(context.Background(), MailOptions{Run: f, Root: root, Plat: noble})
		if err == nil || len(f.calls) != 0 || !gone(root, "/var/lib/hostrix-webmail") || !gone(root, "/etc/dovecot/hostrix-webmail.conf") {
			t.Errorf("%s: err=%v calls=%v", name, err, f.calls)
		}
	}
	other := noble
	other.VersionID = "22.04"
	root, _ := mailRoot(t)
	if err := InstallWebmail(context.Background(), MailOptions{Run: &aptFake{}, Root: root, Plat: other}); err == nil {
		t.Error("other systems must be refused")
	}
}

// records the package pins in force while apt runs
type pinFake struct {
	aptFake
	root string
	pins string
}

func (f *pinFake) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	if c.Bin == "apt-get" && strings.Contains(strings.Join(c.Args, " "), "roundcube-core") {
		b, _ := os.ReadFile(filepath.Join(f.root, "etc/apt/preferences.d/hostrix-webmail"))
		f.pins = string(b)
	}
	return f.aptFake.Run(ctx, c)
}

// with a PHP repository added for other versions, the "php" meta packages must still come from
// Ubuntu: a newer one would bring Apache
func TestWebmailPackages(t *testing.T) {
	for _, fail := range []string{"", "roundcube-core"} {
		root := t.TempDir()
		f := &pinFake{root: root, aptFake: aptFake{failOn: fail}}
		err := webInstaller(f, root, nil).webmailPackages(context.Background())
		if (err != nil) != (fail != "") {
			t.Fatalf("err=%v", err)
		}
		if !f.ran("--no-install-recommends") || !f.ran("--no-remove") || !f.ran("php8.3-fpm roundcube-core roundcube-sqlite3 php8.3-sqlite3") {
			t.Errorf("calls: %v", f.calls)
		}
		if !strings.Contains(f.pins, "Package: php php-* roundcube*") || !strings.Contains(f.pins, "o=Ubuntu") {
			t.Errorf("pins: %q", f.pins)
		}
		if !gone(root, "/etc/apt/preferences.d/hostrix-webmail") {
			t.Error("pins left behind")
		}
	}
}

func TestWebmailFailureRestoresDovecot(t *testing.T) {
	root, old := mailRoot(t)
	f := &aptFake{failOn: "doveconf -n"}
	if err := webInstaller(f, root, nil).webmailConfigure(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if readIn(t, root, "/etc/dovecot/dovecot.conf") != old || !gone(root, "/etc/dovecot/hostrix-webmail.conf") ||
		!gone(root, "/etc/dovecot/hostrix-webmail-sql.conf.ext") || !gone(root, "/etc/nginx/hostrix.d/00-webmail.conf") {
		t.Error("mail settings not restored")
	}
	if f.ran("systemctl stop") || f.ran("systemctl disable") {
		t.Errorf("mail must keep running: %v", f.calls)
	}
}

// a configuration nginx or PHP rejects must not stay behind: it would take every website with it
func TestWebmailRejectedConfigIsRemoved(t *testing.T) {
	for fail, file := range map[string]string{
		"nginx -t":      "/etc/nginx/hostrix.d/00-webmail.conf",
		"php-fpm8.3 -t": "/etc/php/8.3/fpm/pool.d/hostrix-webmail.conf",
	} {
		root, _ := mailRoot(t)
		if err := webInstaller(&aptFake{failOn: fail}, root, nil).webmailConfigure(context.Background()); err == nil {
			t.Fatalf("%s: no error", fail)
		}
		if !gone(root, file) {
			t.Errorf("%s: %s left behind", fail, file)
		}
	}
}

func readFile(root, path string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, path))
	return string(b), err
}

// the scanning worker is switched off, so the proxy has to scan itself; otherwise every message,
// in or out, is turned away with "try again later"
func TestMailFilterScansInTheProxy(t *testing.T) {
	if files := rspamdFiles(); !strings.Contains(files["worker-proxy.inc"], "self_scan = yes;") || !strings.Contains(files["worker-normal.inc"], "enabled = false;") {
		t.Errorf("worker-proxy.inc:\n%s", files["worker-proxy.inc"])
	}
}

// a mail server set up by an earlier version has the broken filter settings
func TestWebmailRepairsAnOlderMailFilter(t *testing.T) {
	const path = "/etc/rspamd/local.d/worker-proxy.inc"
	old := "# Managed by Hostrix\nbind_socket = \"x\";\n"
	for fail, want := range map[string]string{"": rspamdFiles()["worker-proxy.inc"], "rspamadm configtest": old} {
		root, _ := mailRoot(t)
		putIn(t, root, path, old)
		f := &aptFake{failOn: fail}
		err := webInstaller(f, root, nil).webmailConfigure(context.Background())
		if (err != nil) != (fail != "") || readIn(t, root, path) != want {
			t.Errorf("fail=%q err=%v file=%q", fail, err, readIn(t, root, path))
		}
		if fail == "" && !f.ran("systemctl restart rspamd.service") {
			t.Errorf("calls: %v", f.calls)
		}
	}
}

// somebody's own Roundcube must survive every way of installing webmail
func TestWebmailLeavesForeignRoundcubeAlone(t *testing.T) {
	const mine = "<?php // my own settings\n"
	root, _ := mailRoot(t)
	putIn(t, root, "/etc/roundcube/config.inc.php", mine)
	f := &aptFake{}
	err := InstallWebmail(context.Background(), MailOptions{Plat: noble, Run: f, Root: root, Out: &bytes.Buffer{}})
	if err == nil || !strings.Contains(err.Error(), "left alone") || f.ran("roundcube-core") {
		t.Errorf("err=%v calls=%v", err, f.calls)
	}
	for _, force := range []bool{false, true} {
		f = &aptFake{}
		in := webInstaller(f, root, nil)
		in.Mail, in.mailReady, in.Force = true, true, force
		if err := in.webmailStep(context.Background()); err != nil {
			t.Fatal(err)
		}
		if in.webmailReady || len(f.calls) != 0 || !strings.Contains(in.Out.(*bytes.Buffer).String(), "left alone") || webmailRecord(root) != "" {
			t.Errorf("force=%v ready=%v calls=%v record=%s", force, in.webmailReady, f.calls, webmailRecord(root))
		}
	}
	if readIn(t, root, "/etc/roundcube/config.inc.php") != mine {
		t.Error("the settings were replaced")
	}
}

// after Hostrix's own failed attempt the package's settings are no reason to refuse
func TestWebmailRetryAfterOwnFailure(t *testing.T) {
	root, _ := mailRoot(t)
	o := MailOptions{Plat: noble, Run: &aptFake{failOn: "roundcube-core roundcube-sqlite3"}, Root: root, Out: &bytes.Buffer{}}
	if InstallWebmail(context.Background(), o) == nil {
		t.Fatal("the failing package step passed")
	}
	putIn(t, root, "/etc/roundcube/config.inc.php", "<?php // Debian's default\n")
	in := webInstaller(&aptFake{}, root, nil)
	in.Mail, in.mailReady = true, true
	if err := in.webmailStep(context.Background()); err != nil || !in.webmailReady {
		t.Errorf("err=%v ready=%v %s", err, in.webmailReady, in.Out)
	}
}
