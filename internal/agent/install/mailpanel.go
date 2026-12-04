package install

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/mailspec"
)

// MailOptions describes adding the mail server to an installed panel.
type MailOptions struct {
	Run  execx.Runner
	Root string // filesystem prefix, tests only
	Host string // the mail server's own name
	Plat platform.Info
	Out  io.Writer
}

// InstallMail does what "install --mail" does, on its own, and reports failure.
func InstallMail(ctx context.Context, o MailOptions) error {
	if err := mailspec.ServerName(o.Host); err != nil {
		return err
	}
	if !mailspec.PanelInstallSupported(o.Plat.ID, o.Plat.VersionID) {
		return fmt.Errorf("installing the mail server from the panel is supported on Ubuntu 24.04 only")
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: Options{Run: o.Run, Root: o.Root, Out: o.Out}, plat: o.Plat, host: o.Host, livePanel: true}
	// before any package work, including finishing an interrupted one
	if err := in.holdMailUnits(ctx); err != nil {
		return err
	}
	// a run that was killed in the middle of apt leaves dpkg unfinished, and apt refuses to go on
	if res, err := o.Run.Run(ctx, execx.Cmd{Bin: "dpkg", Args: []string{"--force-confold", "--configure", "-a"}, Timeout: 15 * time.Minute}); err != nil || res.Code != 0 {
		fmt.Fprintf(o.Out, "WARNING: could not finish earlier package work: %v %s\n", err, res.Stderr)
	}
	res, err := o.Run.Run(ctx, execx.Cmd{Bin: "apt-get", Args: []string{"-o", "DPkg::Lock::Timeout=600", "update"}, Timeout: 15 * time.Minute})
	if err != nil || res.Code != 0 {
		in.stopMail(ctx)
		return fmt.Errorf("apt-get update failed: %v %s", fmt.Sprint(err), aptReason(res))
	}
	if err = in.mailInstall(ctx); err == nil {
		err = in.mailConfigure(ctx)
	}
	if err != nil {
		in.stopMail(ctx) // the packages enable their services; none of them may run half configured
		return err
	}
	return nil
}
