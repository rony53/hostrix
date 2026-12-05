package install

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/certs"
)

// ---- E-mail: Postfix + Dovecot + Rspamd (opt-in with --mail) ----

const (
	mailGroup  = "postfix" // group that may read the projection database
	rspamdUser = "_rspamd"
	mailTLSDir = "/etc/hostrix/mail"
	redisMark  = "# Managed by Hostrix: no TCP port, tenants share this machine"
)

var mailPackages = []string{"postfix", "postfix-sqlite", "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd", "dovecot-sqlite", "dovecot-sieve", "rspamd", "redis-server"}

// mailServer installs and configures the mail server. A failure leaves e-mail switched off but
// never stops the installation of the panel.
func (in *installer) mailServer(ctx context.Context) error {
	if !in.Mail {
		return nil
	}
	if in.plat.ID != "ubuntu" {
		in.p("      WARNING: e-mail is supported on Ubuntu only; it was not set up.")
		return nil
	}
	err := in.mailInstall(ctx)
	if err == nil {
		err = in.mailConfigure(ctx)
	}
	if err != nil {
		in.p("      WARNING: e-mail was not set up; the installation continues without it.\n%v", err)
		return nil
	}
	in.mailReady = true
	return nil
}

func (in *installer) mailInstall(ctx context.Context) error {
	preseed := fmt.Sprintf("postfix postfix/main_mailer_type select Internet Site\npostfix postfix/mailname string %s\n", in.host)
	if res, err := in.Run.Run(ctx, execx.Cmd{Bin: "debconf-set-selections", Stdin: strings.NewReader(preseed)}); err != nil || res.Code != 0 {
		return fmt.Errorf("debconf preseed failed: %v %s", fmt.Sprint(err), res.Stderr)
	}
	opts := []string{"-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold", "install", "-y"}
	if in.livePanel { // services are held back by InstallMail; and nothing in use may be removed
		opts = append(opts, "--no-remove")
	} else {
		policy := in.path("/usr/sbin/policy-rc.d") // no service may start before it is configured
		if err := os.WriteFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0o755); err == nil {
			defer func() { _ = os.Remove(policy) }()
		}
	}
	args := append(opts, mailPackages...)
	res, err := in.Run.Run(ctx, execx.Cmd{Bin: "apt-get", Args: args, Timeout: 15 * time.Minute})
	if err != nil || res.Code != 0 {
		return fmt.Errorf("mail packages could not be installed: %v %s", fmt.Sprint(err), aptReason(res))
	}
	return nil
}

func postfixMain(host string) string {
	return fmt.Sprintf(`# Managed by Hostrix
compatibility_level = 3.6
myhostname = %s
myorigin = $myhostname
mydestination = $myhostname, localhost
mynetworks = 127.0.0.0/8 [::1]/128
inet_interfaces = all
inet_protocols = all
alias_maps = hash:/etc/aliases
alias_database = hash:/etc/aliases
mailbox_size_limit = 0
message_size_limit = 26214400

virtual_mailbox_domains = proxy:sqlite:/etc/postfix/hostrix-domains.cf
virtual_mailbox_maps = proxy:sqlite:/etc/postfix/hostrix-mailboxes.cf
smtpd_sender_login_maps = proxy:sqlite:/etc/postfix/hostrix-senders.cf
virtual_transport = lmtp:unix:private/dovecot-lmtp

# Sending needs a signed-in mailbox. Local programs of hosting accounts may not send directly.
smtpd_relay_restrictions = permit_sasl_authenticated, reject_unauth_destination
disable_vrfy_command = yes
smtpd_helo_required = yes

smtpd_tls_cert_file = %[2]s/tls.crt
smtpd_tls_key_file = %[2]s/tls.key
smtpd_tls_security_level = may
smtpd_tls_auth_only = yes
smtp_tls_security_level = may
smtp_tls_CApath = /etc/ssl/certs

smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
smtpd_sasl_auth_enable = no

smtpd_milters = unix:rspamd/proxy.sock
non_smtpd_milters =
milter_protocol = 6
milter_default_action = tempfail
milter_mail_macros = i {mail_addr} {client_addr} {client_name} {auth_authen}

# forwarders, mailing lists and automatic replies
%[3]s
`, host, mailTLSDir, strings.Join(postfixFeatures(), "\n"))
}

// postfixSubmission lists the master.cf parameters of the two sending ports (587 and 465).
func postfixSubmission() []string {
	var out []string
	for _, svc := range []string{"submission", "submissions"} {
		p := svc + "/inet/"
		out = append(out,
			p+"syslog_name=postfix/"+svc,
			p+"smtpd_sasl_auth_enable=yes",
			p+"smtpd_relay_restrictions=permit_sasl_authenticated,reject",
			p+"smtpd_sender_restrictions=reject_sender_login_mismatch",
			p+"milter_macro_daemon_name=ORIGINATING")
	}
	return append(out, "submission/inet/smtpd_tls_security_level=encrypt", "submissions/inet/smtpd_tls_wrappermode=yes")
}

func postfixMap(db, query string) string {
	return fmt.Sprintf("# Managed by Hostrix\ndbpath = %s\nquery = %s\n", db, query)
}

func dovecotConf(host string) string {
	return fmt.Sprintf(`# Managed by Hostrix
protocols = imap pop3 lmtp
ssl = required
ssl_cert = <%[2]s/tls.crt
ssl_key = <%[2]s/tls.key
ssl_min_protocol = TLSv1.2
disable_plaintext_auth = yes
auth_mechanisms = plain login
auth_username_format = %%Lu
mail_location = maildir:~/Maildir
first_valid_uid = 10000
mail_plugins = quota

namespace inbox {
  inbox = yes
  mailbox Drafts {
    special_use = \Drafts
    auto = subscribe
  }
  mailbox Sent {
    special_use = \Sent
    auto = subscribe
  }
  mailbox Junk {
    special_use = \Junk
    auto = subscribe
  }
  mailbox Trash {
    special_use = \Trash
    auto = subscribe
  }
}

passdb {
  driver = sql
  args = /etc/dovecot/hostrix-sql.conf.ext
}
userdb {
  driver = sql
  args = /etc/dovecot/hostrix-sql.conf.ext
}

service auth {
  extra_groups = %[3]s
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service auth-worker {
  extra_groups = %[3]s
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}

protocol lmtp {
  postmaster_address = postmaster@%[1]s
  mail_plugins = quota
}
protocol imap {
  mail_plugins = quota imap_quota
}

plugin {
  quota = maildir:User quota
}

# webmail adds its own settings here
!include_try /etc/dovecot/hostrix-webmail.conf

%[4]s
`, host, mailTLSDir, mailGroup, sieveInclude)
}

func dovecotSQL(db string) string {
	return fmt.Sprintf(`# Managed by Hostrix
driver = sqlite
connect = %s
password_query = SELECT address AS user, password FROM mailboxes WHERE address = '%%u' AND login = 1
user_query = SELECT uid, gid, home, quota_rule FROM mailboxes WHERE address = '%%u'
iterate_query = SELECT address AS user FROM mailboxes
`, db)
}

// rspamdFiles are the files of /etc/rspamd/local.d.
func rspamdFiles() map[string]string {
	dkim := filepath.ToSlash(actions.DefaultPaths().DKIMDir)
	return map[string]string{
		"dkim_signing.conf": `# Managed by Hostrix: sign only what a signed-in mailbox sends
path = "` + dkim + `/$domain.$selector.key";
selector = "hostrix";
sign_authenticated = true;
sign_local = false;
use_domain = "header";
allow_hdrfrom_mismatch = false;
allow_username_mismatch = false;
`,
		"redis.conf": "# Managed by Hostrix\nservers = \"/run/redis/redis-server.sock\";\n",
		"ratelimit.conf": `# Managed by Hostrix: a stolen mailbox password must not turn the server into a spam source
rates {
  user {
    selector = "user.lower";
    bucket {
      burst = 200;
      rate = "200 / 1h";
    }
  }
}
`,
		"worker-proxy.inc": `# Managed by Hostrix
bind_socket = "/var/spool/postfix/rspamd/proxy.sock mode=0660 owner=` + rspamdUser + ` group=postfix";
# the proxy scans messages itself: the separate scanning worker is switched off
upstream "local" {
  default = yes;
  self_scan = yes;
}
`,
		"worker-normal.inc":     "# Managed by Hostrix\nenabled = false;\n",
		"worker-controller.inc": "# Managed by Hostrix\nenabled = false;\n",
	}
}

func (in *installer) mailConfigure(ctx context.Context) error {
	paths := actions.DefaultPaths()
	for _, m := range [][2]string{{"dovecot", mailGroup}, {rspamdUser, "redis"}, {rspamdUser, "postfix"}} {
		if err := in.run(ctx, "usermod", "-aG", m[1], m[0]); err != nil {
			return err
		}
	}
	readers, err := lookupUser(mailGroup)
	if err != nil {
		return err
	}
	signer, err := lookupUser(rspamdUser)
	if err != nil {
		return err
	}
	postfix, err := lookupUser("postfix")
	if err != nil {
		return err
	}
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{filepath.Dir(paths.MailDB), 0o751, 0, 0}, // rspamd passes through to the keys but cannot read the database
		{paths.DKIMDir, 0o750, 0, signer[1]},
		{mailTLSDir, 0o700, 0, 0},
		{"/var/spool/postfix/rspamd", 0o750, signer[0], postfix[1]},
	} {
		p := in.path(d.path)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
		if err := os.Chown(p, d.uid, d.gid); err != nil {
			return err
		}
	}
	if _, err := os.Stat(in.path(mailTLSDir + "/tls.key")); os.IsNotExist(err) {
		crt, key, err := certs.SelfSigned([]string{in.host, "localhost"}, nil, 825*24*time.Hour)
		if err != nil {
			return err
		}
		if err := in.write(mailTLSDir+"/tls.crt", string(crt), 0o644, 0, 0); err != nil {
			return err
		}
		if err := in.write(mailTLSDir+"/tls.key", string(key), 0o600, 0, 0); err != nil {
			return err
		}
	}
	db := in.path(paths.MailDB)
	if err := actions.InitMailDB(db); err != nil {
		return err
	}
	if err := os.Chmod(db, 0o640); err != nil {
		return err
	}
	if err := os.Chown(db, 0, readers[1]); err != nil {
		return err
	}

	files := map[string]string{
		"/etc/postfix/main.cf":              postfixMain(in.host),
		"/etc/postfix/hostrix-domains.cf":   postfixMap(paths.MailDB, "SELECT 1 FROM domains WHERE name='%s'"),
		"/etc/postfix/hostrix-mailboxes.cf": postfixMap(paths.MailDB, "SELECT 1 FROM mailboxes WHERE address='%s'"),
		"/etc/postfix/hostrix-senders.cf":   postfixMap(paths.MailDB, "SELECT address FROM mailboxes WHERE address='%s' AND login=1"),
		"/etc/dovecot/dovecot.conf":         dovecotConf(in.host),
		"/etc/dovecot/hostrix-sql.conf.ext": dovecotSQL(paths.MailDB),
	}
	for name, body := range rspamdFiles() {
		files["/etc/rspamd/local.d/"+name] = body
	}
	for path, body := range files {
		if err := in.write(path, body, 0o644, 0, 0); err != nil {
			return err
		}
	}
	redis, err := os.ReadFile(in.path("/etc/redis/redis.conf"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(redis), redisMark) {
		add := "\n" + redisMark + "\nport 0\nunixsocket /run/redis/redis-server.sock\nunixsocketperm 770\n"
		if err := os.WriteFile(in.path("/etc/redis/redis.conf"), append(redis, add...), 0o640); err != nil {
			return err
		}
	}
	if err := in.mailFeatureFiles(ctx); err != nil {
		return err
	}
	if err := in.releaseMailUnits(ctx); err != nil { // configured now: they may start
		return err
	}
	if in.Root != "" {
		return nil
	}
	if err := in.replyServiceSetup(ctx); err != nil {
		return err
	}
	for _, line := range []string{"submission inet n - y - - smtpd", "submissions inet n - y - - smtpd"} {
		name := strings.Fields(line)[0]
		if err := in.run(ctx, "postconf", "-M", name+"/inet="+line); err != nil {
			return err
		}
	}
	for _, p := range postfixSubmission() {
		if err := in.run(ctx, "postconf", "-P", p); err != nil {
			return err
		}
	}
	if err := in.checkMail(ctx); err != nil {
		return err
	}
	for _, unit := range []string{"redis-server.service", "rspamd.service", "dovecot.service", "postfix.service"} {
		if err := in.run(ctx, "systemctl", "enable", unit); err != nil {
			return err
		}
		if err := in.run(ctx, "systemctl", "restart", unit); err != nil {
			return err
		}
	}
	return in.markMailFeatures()
}
