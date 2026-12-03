package install

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
)

// While the panel sets up mail, a systemd condition that can never hold keeps these units from
// starting, also after a reboot. Unlike policy-rc.d it leaves every other service alone.
var mailHeldUnits = []string{"postfix.service", "postfix@.service", "dovecot.service", "rspamd.service", "redis-server.service"}

const holdFile = "# Managed by Hostrix: removed once e-mail is configured.\n[Unit]\nConditionPathExists=/nonexistent/hostrix-mail-not-configured\n"

func (in *installer) holdPath(unit string) string {
	return in.path(filepath.Join("/etc/systemd/system", unit+".d", "hostrix-setup.conf"))
}

func (in *installer) daemonReload(ctx context.Context) error {
	return in.run(context.WithoutCancel(ctx), "systemctl", "daemon-reload")
}

func (in *installer) holdMailUnits(ctx context.Context) error {
	for _, u := range mailHeldUnits {
		p := in.holdPath(u)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(holdFile), 0o644); err != nil {
			return err
		}
	}
	return in.daemonReload(ctx)
}

func (in *installer) releaseMailUnits(ctx context.Context) error {
	removed := false
	for _, u := range mailHeldUnits {
		err := os.Remove(in.holdPath(u))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		removed = removed || err == nil
	}
	if !removed {
		return nil
	}
	return in.daemonReload(ctx)
}

// stopMail leaves nothing of a failed setup running or able to start.
func (in *installer) stopMail(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	_ = in.holdMailUnits(ctx)
	_, _ = in.Run.Run(ctx, execx.Cmd{Bin: "systemctl",
		Args: []string{"disable", "--now", "postfix.service", "dovecot.service", "rspamd.service", "redis-server.service"}, Timeout: time.Minute})
}
