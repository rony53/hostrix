package install

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/guardfiles"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
)

// GuardOptions describes one guard to add to a running panel.
type GuardOptions struct {
	Run                 execx.Runner
	Tool                string
	Plat                platform.Info
	AdminPort, UserPort int
	Root                string // tests only
	Out                 io.Writer
}

// crowdsecAcquis has CrowdSec read the logs of the hosted websites.
const crowdsecAcquis = `# Managed by Hostrix
filenames:
  - /var/log/hostrix-web/*.log
labels:
  type: nginx
`

const wafLogrotate = `# Managed by Hostrix
/var/log/hostrix-waf/audit.log {
    daily
    rotate 7
    maxsize 50M
    missingok
    notifempty
    compress
    copytruncate
}
`

// InstallGuard installs Fail2ban, CrowdSec or ModSecurity from Ubuntu's repositories.
func InstallGuard(ctx context.Context, o GuardOptions) error {
	if !mailspec.PanelInstallSupported(o.Plat.ID, o.Plat.VersionID) {
		return fmt.Errorf("supported on Ubuntu 24.04 only")
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: Options{Run: o.Run, Root: o.Root, Out: o.Out}, plat: o.Plat, livePanel: true}
	// a run that was killed in the middle of apt leaves dpkg unfinished, and apt refuses to go on
	_, _ = o.Run.Run(ctx, execx.Cmd{Bin: "dpkg", Args: []string{"--force-confold", "--configure", "-a"}, Timeout: 15 * time.Minute})
	if err := in.guardApt(ctx, "update"); err != nil {
		return err
	}
	switch o.Tool {
	case proto.ToolFail2ban:
		// configured before the package starts it for the first time
		if err := guardfiles.Fail2ban(&txn.Tx{}, o.Root, fwspec.DefaultFail2ban(), o.AdminPort, o.UserPort); err != nil {
			return err
		}
		if err := in.guardApt(ctx, "install", "fail2ban", "nftables"); err != nil {
			return err
		}
		return in.guardRun(ctx, []string{"fail2ban-client", "-t"}, []string{"systemctl", "enable", "fail2ban.service"}, []string{"systemctl", "restart", "fail2ban.service"})
	case proto.ToolCrowdSec:
		if err := in.guardApt(ctx, "install", "crowdsec", "nftables"); err != nil {
			return err
		}
		if err := os.MkdirAll(in.path("/etc/crowdsec/acquis.d"), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(in.path("/etc/crowdsec/acquis.d/hostrix.yaml"), []byte(crowdsecAcquis), 0o644); err != nil {
			return err
		}
		if err := in.guardRun(ctx, []string{"systemctl", "enable", "crowdsec.service"}, []string{"systemctl", "restart", "crowdsec.service"}); err != nil {
			return err
		}
		// installed once the engine runs, so that the package can register itself with it
		if err := in.guardApt(ctx, "install", "crowdsec-firewall-bouncer"); err != nil {
			return err
		}
		return in.guardRun(ctx, []string{"systemctl", "enable", "crowdsec-firewall-bouncer.service"}, []string{"systemctl", "restart", "crowdsec-firewall-bouncer.service"})
	case proto.ToolModSecurity:
		if err := in.guardApt(ctx, "install", "libnginx-mod-http-modsecurity", "modsecurity-crs"); err != nil {
			return err
		}
		if err := os.MkdirAll(in.path("/etc/logrotate.d"), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(in.path("/etc/logrotate.d/hostrix-waf"), []byte(wafLogrotate), 0o644); err != nil {
			return err
		}
		tx := &txn.Tx{}
		err := guardfiles.WAF(tx, o.Root, fwspec.DefaultWAF())
		if err == nil {
			err = in.guardRun(ctx, []string{"nginx", "-t"}, []string{"systemctl", "restart", "nginx.service"})
		}
		if err != nil { // websites must keep working
			_ = tx.Rollback()
			_ = in.guardRun(ctx, []string{"systemctl", "restart", "nginx.service"})
		}
		return err
	}
	return fmt.Errorf("unknown tool %q", o.Tool)
}

// guardApt runs apt without letting it remove anything that is on the server.
func (in *installer) guardApt(ctx context.Context, op string, pkgs ...string) error {
	args := []string{"-o", "DPkg::Lock::Timeout=600", op}
	if op == "install" {
		args = append([]string{"-o", "Dpkg::Options::=--force-confold"}, args...)
		args = append(args, "-y", "--no-remove", "--no-install-recommends")
		args = append(args, pkgs...)
	}
	res, err := in.runUnlocked(ctx, execx.Cmd{Bin: "apt-get", Args: args, Timeout: 15 * time.Minute}, "")
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("apt-get %s failed: %s", op, aptReason(res))
	}
	return nil
}

func (in *installer) guardRun(ctx context.Context, commands ...[]string) error {
	for _, c := range commands {
		res, err := in.Run.Run(ctx, execx.Cmd{Bin: c[0], Args: c[1:], Timeout: 3 * time.Minute})
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return fmt.Errorf("%v failed: %s", c, aptReason(res))
		}
	}
	return nil
}
