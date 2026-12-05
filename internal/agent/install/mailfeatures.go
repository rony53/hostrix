package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/mailspec"
)

// ---- forwarders, mailing lists, automatic replies and spam filters ----

const (
	replyUser    = actions.ReplyUser
	aliasMap     = "/etc/postfix/hostrix-aliases.cf"
	closedMap    = "/etc/postfix/hostrix-restricted.cf"
	sieveConf    = "/etc/dovecot/hostrix-sieve.conf"
	sieveInclude = "!include_try " + sieveConf
	spamHeader   = "/etc/rspamd/local.d/milter_headers.conf"
	postfixCf    = "/etc/postfix/main.cf"
	postfixProcs = "/etc/postfix/master.cf"
)

// aliasQuery leaves out destinations that are another account's closed list: expanding to one would
// get around the rule on who may write to it, whichever of the two was set up first.
const aliasQuery = "SELECT destination FROM aliases WHERE address='%s' AND destination NOT IN " +
	"(SELECT address FROM restricted WHERE owner_uid<>aliases.owner_uid)"

// replyService is the master.cf entry that hands copies of messages to the reply program. It runs as
// a user of its own, the only one besides root that may send without signing in.
const replyService = "hostrix-reply unix - n n - 2 pipe user=" + replyUser +
	" argv=" + binDest + "/hostrix-agent autoreply ${sender} ${user}"

// postfixFeatures are the main.cf settings the features need.
func postfixFeatures() []string {
	return []string{
		"virtual_alias_maps = proxy:sqlite:" + aliasMap,
		"authorized_submit_users = root, " + replyUser,
		"transport_maps = inline:{ " + mailspec.ReplyDomain + "=hostrix-reply: }",
		"smtpd_recipient_restrictions = check_recipient_access inline:{ " + mailspec.ReplyDomain + "=reject }, " +
			"check_recipient_access proxy:sqlite:" + closedMap,
		"hostrix-reply_destination_recipient_limit = 1",
	}
}

func dovecotSieve(dir string) string {
	return `# Managed by Hostrix: spam filters of the mail domains
protocol lmtp {
  mail_plugins = quota sieve
}
plugin {
  sieve = file:` + dir + `/%d/%n.sieve
}
`
}

// mailFeatureFiles creates the reply program's user and folders and writes the settings that are
// files of their own.
func (in *installer) mailFeatureFiles(ctx context.Context) error {
	paths := actions.DefaultPaths()
	if err := in.ensureSystemUser(ctx, replyUser); err != nil {
		return err
	}
	reply, err := in.lookupIDs(replyUser)
	if err != nil {
		return err
	}
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{paths.ReplyDir, 0o750, 0, reply[1]},
		{paths.SieveDir, 0o755, 0, 0},
		{paths.ReplyStateDir, 0o700, reply[0], reply[1]},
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
	for path, body := range map[string]string{
		aliasMap:  postfixMap(paths.MailDB, aliasQuery),
		closedMap: postfixMap(paths.MailDB, "SELECT 'permit_sasl_authenticated, reject' FROM restricted WHERE address='%s'"),
		sieveConf: dovecotSieve(paths.SieveDir),
		spamHeader: `# Managed by Hostrix: the spam filters of the mail domains read this header
use = ["remove-headers", "x-spam-level"];
skip_local = false;
# a header the sender wrote must go, also when the filter adds none of its own (low scores)
routines {
  remove-headers {
    headers {
      "X-Spam-Level" = 0;
    }
  }
}
`,
	} {
		if err := in.write(path, body, 0o644, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

// replyServiceSetup adds the reply program to Postfix.
func (in *installer) replyServiceSetup(ctx context.Context) error {
	return in.run(ctx, "postconf", "-M", "hostrix-reply/unix="+replyService)
}

// markMailFeatures tells the agent that the mail server can do these.
func (in *installer) markMailFeatures() error {
	return in.write(actions.DefaultPaths().MailFeatures, actions.MailFeaturesVersion+"\n", 0o644, 0, 0)
}

// UpgradeMail adds the features to a mail server Hostrix installed earlier. Mail keeps running; if a
// step fails, the settings are put back as they were.
func UpgradeMail(ctx context.Context, o MailOptions) error {
	return upgradeMail(ctx, o, nil, nil)
}

func upgradeMail(ctx context.Context, o MailOptions, lookup func(string) ([2]int, error), chown func(string, int, int) error) error {
	if !mailspec.PanelInstallSupported(o.Plat.ID, o.Plat.VersionID) {
		return fmt.Errorf("updating the mail server from the panel is supported on Ubuntu 24.04 only")
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: Options{Run: o.Run, Root: o.Root, Out: o.Out}, plat: o.Plat, livePanel: true, lookup: lookup, chown: chown}
	main, err := os.ReadFile(in.path(postfixCf))
	if err != nil || !strings.HasPrefix(string(main), "# Managed by Hostrix") {
		return fmt.Errorf("there is no mail server set up by Hostrix to update")
	}
	for _, apt := range [][]string{
		{"-o", "DPkg::Lock::Timeout=600", "update"},
		{"-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "--no-remove", "dovecot-sieve"},
	} {
		res, err := o.Run.Run(ctx, execx.Cmd{Bin: "apt-get", Args: apt, Timeout: 15 * time.Minute})
		if err != nil || res.Code != 0 {
			return fmt.Errorf("the packages could not be installed: %v %s", fmt.Sprint(err), aptReason(res))
		}
	}
	restore, err := in.keepFiles(postfixCf, postfixProcs, aliasMap, closedMap, "/etc/dovecot/dovecot.conf", sieveConf, spamHeader,
		actions.DefaultPaths().MailFeatures)
	if err != nil {
		return err
	}
	if err := in.applyMailFeatures(ctx); err != nil {
		restore()
		return errors.Join(err, in.restartMail(context.WithoutCancel(ctx)))
	}
	return nil
}

func (in *installer) applyMailFeatures(ctx context.Context) error {
	if err := actions.InitMailDB(in.path(actions.DefaultPaths().MailDB)); err != nil { // adds the new tables
		return err
	}
	if err := in.mailFeatureFiles(ctx); err != nil {
		return err
	}
	dovecot, err := os.ReadFile(in.path("/etc/dovecot/dovecot.conf"))
	if err != nil {
		return err
	}
	if !strings.Contains(string(dovecot), sieveInclude) {
		if err := in.write("/etc/dovecot/dovecot.conf", strings.TrimRight(string(dovecot), "\n")+"\n\n"+sieveInclude+"\n", 0o644, 0, 0); err != nil {
			return err
		}
	}
	if err := in.replyServiceSetup(ctx); err != nil {
		return err
	}
	for _, s := range postfixFeatures() {
		if err := in.run(ctx, "postconf", "-e", s); err != nil {
			return err
		}
	}
	if err := in.checkMail(ctx); err != nil {
		return err
	}
	if err := in.restartMail(ctx); err != nil {
		return err
	}
	return in.markMailFeatures()
}

func (in *installer) checkMail(ctx context.Context) error {
	for _, check := range [][]string{{"postfix", "check"}, {"doveconf", "-n"}, {"rspamadm", "configtest"}} {
		if err := in.run(ctx, check[0], check[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func (in *installer) restartMail(ctx context.Context) error {
	var errs []error
	for _, unit := range []string{"rspamd.service", "dovecot.service", "postfix.service"} {
		errs = append(errs, in.run(ctx, "systemctl", "restart", unit))
	}
	return errors.Join(errs...)
}
