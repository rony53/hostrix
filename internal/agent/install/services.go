package install

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/mdb"
	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/crypto"
)

//go:embed pdns-schema.sql
var pdnsSchema string

//go:embed pma-signon.php
var pmaSignon string

const pmaPort = 2096

func (in *installer) run(ctx context.Context, bin string, args ...string) error {
	res, err := in.Run.Run(ctx, execx.Cmd{Bin: bin, Args: args, Timeout: 2 * time.Minute})
	if err != nil || res.Code != 0 {
		return fmt.Errorf("%s %v failed: %v %s", bin, args, fmt.Sprint(err), strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

func (in *installer) write(path string, content string, mode os.FileMode, uid, gid int) error {
	p := in.path(path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil { //nolint:gosec // G703: the installer passes fixed paths
		return err
	}
	if err := os.Chmod(p, mode); err != nil {
		return err
	}
	return in.own(p, uid, gid)
}

func (in *installer) own(path string, uid, gid int) error {
	if in.chown != nil {
		return in.chown(path, uid, gid)
	}
	return os.Chown(path, uid, gid)
}

func (in *installer) lookupIDs(name string) ([2]int, error) {
	if in.lookup != nil {
		return in.lookup(name)
	}
	return lookupUser(name)
}

func (in *installer) ensureSystemUser(ctx context.Context, name string) error {
	if !in.exists(ctx, "group", name) {
		if err := in.run(ctx, "groupadd", "--system", name); err != nil {
			return err
		}
	}
	if !in.exists(ctx, "passwd", name) {
		return in.run(ctx, "useradd", "--system", "--gid", name, "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name)
	}
	return nil
}

func ids(name string) (uid, gid int, err error) {
	u, e := lookupUser(name)
	return u[0], u[1], e
}

// dataServices installs and configures MariaDB, phpMyAdmin (single sign-on), PowerDNS, Pure-FTPd and
// OpenSSH (SFTP chroot + jailed shell).
func (in *installer) dataServices(ctx context.Context) error {
	if err := in.mariadb(ctx); err != nil {
		return fmt.Errorf("mariadb: %w", err)
	}
	if in.plat.Family == "debian" { // phpMyAdmin is only packaged for the Debian family here
		if err := in.phpmyadmin(ctx); err != nil {
			return fmt.Errorf("phpmyadmin: %w", err)
		}
	}
	if err := in.powerdns(ctx); err != nil {
		return fmt.Errorf("powerdns: %w", err)
	}
	if err := in.pureftpd(ctx); err != nil {
		return fmt.Errorf("pure-ftpd: %w", err)
	}
	if err := in.sshd(ctx); err != nil {
		return fmt.Errorf("sshd: %w", err)
	}
	return nil
}

// ---- MariaDB ----

const mariadbConf = `# Managed by Hostrix
[mysqld]
bind-address = 127.0.0.1
local_infile = 0
skip-name-resolve
character-set-server = utf8mb4
collation-server = utf8mb4_unicode_ci
`

func (in *installer) mariadb(ctx context.Context) error {
	confDir := "/etc/mysql/mariadb.conf.d"
	if in.plat.Family == "rhel" {
		confDir = "/etc/my.cnf.d"
	}
	if err := in.write(filepath.Join(confDir, "99-hostrix.cnf"), mariadbConf, 0o644, 0, 0); err != nil {
		return err
	}
	if in.Root != "" {
		return nil
	}
	if err := in.run(ctx, "systemctl", "enable", "mariadb.service"); err != nil {
		return err
	}
	if err := in.run(ctx, "systemctl", "restart", "mariadb.service"); err != nil {
		return err
	}
	// equivalent of mariadb-secure-installation: no anonymous users, no test database
	c := &mdb.Client{}
	var err error
	for i := 0; i < 30; i++ {
		if err = c.Exec(ctx, "SELECT 1"); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return fmt.Errorf("server did not come up: %w", err)
	}
	for _, s := range []string{"DROP USER IF EXISTS ''@'localhost'", "DROP USER IF EXISTS ''@'%'", "DROP DATABASE IF EXISTS test"} {
		if err := c.Exec(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// ---- phpMyAdmin ----

const pmaPool = `; Managed by Hostrix: phpMyAdmin runs as its own unprivileged user.
[hostrix-pma]
user = hostrix-pma
group = hostrix-pma
listen = /run/php/hostrix-pma.sock
listen.owner = %[1]s
listen.group = %[1]s
listen.mode = 0660
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 30s
php_admin_value[session.save_path] = /var/lib/hostrix/pma/sessions
php_admin_value[upload_tmp_dir] = /var/lib/phpmyadmin/tmp
php_admin_value[expose_php] = off
; database imports: PHP's defaults (2M upload, 8M post) reject almost every real dump
php_admin_value[upload_max_filesize] = 256M
php_admin_value[post_max_size] = 260M
php_admin_value[memory_limit] = 512M
php_admin_value[max_execution_time] = 600
php_admin_value[max_input_time] = 600
php_admin_flag[allow_url_include] = off
`

const pmaVhost = `# Managed by Hostrix: phpMyAdmin on its own port, signed in only through the panel.
server {
    listen %[1]d ssl http2;
    listen [::]:%[1]d ssl http2;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate %[2]s;
    ssl_certificate_key %[3]s;
    error_page 497 =307 https://$http_host$request_uri; # plain http:// on this port
    root /usr/share/phpmyadmin;
    index index.php;
    client_max_body_size 260m;
    fastcgi_read_timeout 600s;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Content-Type-Options nosniff always;

    location = /hostrix-signon.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME /usr/share/hostrix-pma/signon.php;
        fastcgi_pass unix:/run/php/hostrix-pma.sock;
    }
    location = /signon-failed.html { default_type text/html; return 401 "<p>Your phpMyAdmin session expired. Open phpMyAdmin again from the panel.</p>"; }
    location = /signed-out.html    { default_type text/html; return 200 "<p>Signed out. You can close this tab.</p>"; }
    location ~ ^/(libraries|templates|vendor|setup|locale|doc|examples|sql|test)/ { deny all; }
    location ~ /\. { deny all; }
    location ~ \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:/run/php/hostrix-pma.sock;
    }
    location / { try_files $uri $uri/ =404; }
}
`

func (in *installer) phpmyadmin(ctx context.Context) error {
	if err := in.ensureSystemUser(ctx, "hostrix-pma"); err != nil {
		return err
	}
	pu, pg, err := ids("hostrix-pma")
	if err != nil {
		return err
	}
	for _, d := range []struct {
		p    string
		mode os.FileMode
	}{{"/var/lib/hostrix/pma", 0o750}, {"/var/lib/hostrix/pma/sso", 0o700}, {"/var/lib/hostrix/pma/sessions", 0o700}, {"/var/lib/phpmyadmin/tmp", 0o700}} {
		p := in.path(d.p)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
		if err := os.Chown(p, pu, pg); err != nil {
			return err
		}
	}
	if err := in.write("/usr/share/hostrix-pma/signon.php", pmaSignon, 0o644, 0, 0); err != nil {
		return err
	}
	conf := fmt.Sprintf(`<?php
// Managed by Hostrix: single sign-on only. Credentials are one-time, per-session database users.
$cfg['blowfish_secret'] = '%s';
$cfg['Servers'] = [];
$i = 1;
$cfg['Servers'][$i]['auth_type'] = 'signon';
$cfg['Servers'][$i]['SignonSession'] = 'HostrixPMA';
$cfg['Servers'][$i]['SignonURL'] = '/signon-failed.html';
$cfg['Servers'][$i]['LogoutURL'] = '/signed-out.html';
$cfg['Servers'][$i]['host'] = 'localhost';
$cfg['Servers'][$i]['AllowNoPassword'] = false;
$cfg['Servers'][$i]['hide_db'] = '^(information_schema|mysql|performance_schema|sys)$';
$cfg['AllowArbitraryServer'] = false;
$cfg['LoginCookieValidity'] = 3600;
$cfg['TempDir'] = '/var/lib/phpmyadmin/tmp';
$cfg['VersionCheck'] = false;
$cfg['SendErrorReports'] = 'never';
$cfg['ShowPhpInfo'] = false;
`, strings.TrimRight(crypto.RandomToken(24), "="))
	if err := in.write("/etc/phpmyadmin/conf.d/90-hostrix.php", conf, 0o644, 0, 0); err != nil {
		return err
	}
	vers := in.plat.PHPVersions(in.Root)
	if len(vers) == 0 {
		return fmt.Errorf("no PHP-FPM found for phpMyAdmin")
	}
	web := in.plat.WebUser
	if err := in.pmaPools(vers, web); err != nil {
		return err
	}
	if err := in.write("/etc/nginx/hostrix.d/00-phpmyadmin.conf",
		fmt.Sprintf(pmaVhost, pmaPort, in.cfg.API.TLSCert, in.cfg.API.TLSKey), 0o644, 0, 0); err != nil {
		return err
	}
	if in.Root != "" {
		return nil
	}
	for _, v := range vers {
		if err := in.run(ctx, "systemctl", "reload-or-restart", in.plat.PHPService(v)); err != nil {
			return err
		}
	}
	if err := in.run(ctx, "nginx", "-t"); err != nil {
		return err
	}
	return in.run(ctx, "systemctl", "reload-or-restart", "nginx.service")
}

// pmaPools puts the phpMyAdmin pool into exactly one PHP version (it has one socket): the one that
// has it already, otherwise the newest.
func (in *installer) pmaPools(vers []string, webUser string) error {
	file := func(v string) string { return filepath.Join(in.plat.PHPPoolDir(v), "hostrix-pma.conf") }
	keep := vers[0]
	for _, v := range vers {
		if _, err := os.Stat(in.path(file(v))); err == nil {
			keep = v
			break
		}
	}
	for _, v := range vers {
		if v == keep {
			continue
		}
		if err := os.Remove(in.path(file(v))); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return in.write(file(keep), fmt.Sprintf(pmaPool, webUser), 0o644, 0, 0)
}

// ---- PowerDNS ----

func globalIPs() []string {
	var out []string
	for _, ip := range localIPs() {
		out = append(out, ip.String())
	}
	return out
}

func (in *installer) powerdns(ctx context.Context) error {
	ips := globalIPs()
	if len(ips) == 0 {
		in.p("      no public IP address found: PowerDNS will listen on 0.0.0.0 (check for a conflict with systemd-resolved)")
		ips = []string{"0.0.0.0"}
	}
	key := crypto.RandomToken(32)
	if err := in.write("/etc/hostrix/pdns-api.key", key+"\n", 0o600, 0, 0); err != nil {
		return err
	}
	pdnsUID, pdnsGID := 0, 0
	if u, err := lookupUser("pdns"); err == nil {
		pdnsUID, pdnsGID = u[0], u[1]
	}
	// remove the packages' default backends so only ours is launched
	for _, f := range []string{"/etc/powerdns/pdns.d/bind.conf", "/etc/powerdns/pdns.d/pdns.local.gsqlite3.conf", "/etc/powerdns/pdns.d/gsqlite3.conf"} {
		_ = os.Remove(in.path(f))
	}
	db := "/var/lib/powerdns/pdns.sqlite3"
	conf := fmt.Sprintf(`# Managed by Hostrix
launch=gsqlite3
gsqlite3-database=%s
gsqlite3-dnssec=yes
local-address=%s
local-port=53
api=yes
api-key=%s
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1,::1
default-api-rectify=yes
default-soa-edit=INCEPTION-INCREMENT
version-string=anonymous
`, db, strings.Join(ips, ","), key)
	if err := in.write("/etc/powerdns/pdns.d/zz-hostrix.conf", conf, 0o640, 0, pdnsGID); err != nil {
		return err
	}
	if err := os.MkdirAll(in.path("/var/lib/powerdns"), 0o755); err != nil {
		return err
	}
	if err := in.initPDNSDB(in.path(db), pdnsUID, pdnsGID); err != nil {
		return err
	}
	if in.Root != "" {
		return nil
	}
	if err := in.run(ctx, "systemctl", "enable", "pdns.service"); err != nil {
		return err
	}
	return in.run(ctx, "systemctl", "restart", "pdns.service")
}

func (in *installer) initPDNSDB(path string, uid, gid int) error {
	_, statErr := os.Stat(path)
	d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if os.IsNotExist(statErr) {
		if _, err := d.Exec(pdnsSchema); err != nil {
			return fmt.Errorf("create PowerDNS schema: %w", err)
		}
	}
	for _, f := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if _, err := os.Stat(f); err == nil {
			_ = os.Chown(f, uid, gid)
			_ = os.Chmod(f, 0o640)
		}
	}
	return os.Chown(filepath.Dir(path), uid, gid)
}

// ---- Pure-FTPd ----

func (in *installer) pureftpd(ctx context.Context) error {
	conf := map[string]string{
		"ChrootEveryone": "yes", "NoAnonymous": "yes", "PureDB": "/etc/pure-ftpd/pureftpd.pdb", "MinUID": "10000",
		"TLS": "2", "PassivePortRange": "30000 30100", "UnixAuthentication": "no", "PAMAuthentication": "no", "DontResolve": "yes",
		"MaxClientsNumber": "50", "MaxClientsPerIP": "8", "AnonymousCantUpload": "yes", "Umask": "077 077", "CreateHomeDir": "no",
		"MaxIdleTime": "15", "TLSCipherSuite": "HIGH:MEDIUM:+TLSv1:!SSLv2:!SSLv3",
	}
	for k, v := range conf {
		if err := in.write("/etc/pure-ftpd/conf/"+k, v+"\n", 0o644, 0, 0); err != nil {
			return err
		}
	}
	// virtual users only: drop the distro's unix/pam authentication entries, keep PureDB
	authDir := in.path("/etc/pure-ftpd/auth")
	_ = os.MkdirAll(authDir, 0o755)
	if ents, err := os.ReadDir(authDir); err == nil {
		for _, e := range ents {
			if strings.Contains(e.Name(), "unix") || strings.Contains(e.Name(), "pam") || strings.Contains(e.Name(), "pure") {
				_ = os.Remove(filepath.Join(authDir, e.Name()))
			}
		}
	}
	if err := os.Symlink("/etc/pure-ftpd/conf/PureDB", filepath.Join(authDir, "50pure")); err != nil && !os.IsExist(err) {
		return err
	}
	if err := in.ftpCertificate(); err != nil {
		return err
	}
	if _, err := os.Stat(in.path("/etc/pure-ftpd/pureftpd.passwd")); os.IsNotExist(err) {
		if err := in.write("/etc/pure-ftpd/pureftpd.passwd", "", 0o600, 0, 0); err != nil {
			return err
		}
	}
	if in.Root != "" {
		return nil
	}
	if err := in.run(ctx, "pure-pw", "mkdb", "/etc/pure-ftpd/pureftpd.pdb", "-f", "/etc/pure-ftpd/pureftpd.passwd"); err != nil {
		return err
	}
	if err := in.run(ctx, "systemctl", "enable", "pure-ftpd.service"); err != nil {
		return err
	}
	return in.run(ctx, "systemctl", "restart", "pure-ftpd.service")
}

// ftpCertificate gives Pure-FTPd a self-signed certificate unless it has a usable one.
func (in *installer) ftpCertificate() error {
	const pem = "/etc/ssl/private/pure-ftpd.pem"
	if keep, err := in.keepCertificate(in.path(pem), in.path(pem)); err != nil || keep {
		return err
	}
	host, _ := os.Hostname()
	if in.Hostname != "" {
		host = in.Hostname
	}
	crt, key, err := certs.SelfSigned([]string{host, "localhost"}, nil, 825*24*time.Hour)
	if err != nil {
		return err
	}
	return in.write(pem, string(key)+string(crt), 0o600, 0, 0)
}

// ---- OpenSSH: SFTP chroot + jailed shell ----

const sshdConf = `# Managed by Hostrix. SSH access exists only for accounts the panel gives keys to.
# Order matters: for each keyword the first matching Match block wins, so the shell group comes first.
Match Group hostrix-shell
    AuthorizedKeysFile /etc/ssh/hostrix-keys/%u
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
    ChrootDirectory none
    ForceCommand /usr/local/hostrix/bin/hostrix-agent shell

Match Group hostrix-sftp
    AuthorizedKeysFile /etc/ssh/hostrix-keys/%u
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
    ChrootDirectory /srv/hostrix-sftp/%u
    ForceCommand internal-sftp -d /home -u 022
`

func (in *installer) sshd(ctx context.Context) error {
	for _, g := range []string{"hostrix-sftp", "hostrix-shell"} {
		if in.Root == "" && !in.exists(ctx, "group", g) {
			if err := in.run(ctx, "groupadd", "--system", g); err != nil {
				return err
			}
		}
	}
	for _, d := range []struct {
		p    string
		mode os.FileMode
	}{{"/srv/hostrix-sftp", 0o755}, {"/etc/ssh/hostrix-keys", 0o755}, {"/etc/ssh/sshd_config.d", 0o755}} {
		p := in.path(d.p)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
	}
	conf := in.path("/etc/ssh/sshd_config.d/50-hostrix.conf")
	prev, _ := os.ReadFile(conf)
	if err := os.WriteFile(conf, []byte(sshdConf), 0o644); err != nil {
		return err
	}
	if in.Root != "" {
		return nil
	}
	unit, _ := in.plat.Unit("ssh")
	_ = os.MkdirAll("/run/sshd", 0o755)               // privilege-separation dir; sshd -t refuses to run without it while sshd is stopped
	if err := in.run(ctx, "sshd", "-t"); err != nil { // never leave a config sshd refuses
		if prev != nil {
			_ = os.WriteFile(conf, prev, 0o644)
		} else {
			_ = os.Remove(conf)
		}
		return err
	}
	if err := in.run(ctx, "systemctl", "enable", unit); err != nil {
		return err
	}
	return in.run(ctx, "systemctl", "reload-or-restart", unit)
}
