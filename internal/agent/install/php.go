package install

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/install/phprepo"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/proto"
)

// PHPOptions describes adding one PHP version to an installed server.
type PHPOptions struct {
	Run     execx.Runner
	Root    string // filesystem prefix, tests only
	Version string
	Plat    platform.Info
	Out     io.Writer
}

// InstallPHP installs one version from ppa:ondrej/php and wires it up the way the panel installer
// wires the distribution's PHP.
func InstallPHP(ctx context.Context, o PHPOptions) error {
	if !slices.Contains(proto.InstallablePHP, o.Version) {
		return fmt.Errorf("PHP %q cannot be installed from the panel", o.Version)
	}
	if o.Plat.ID != "ubuntu" {
		return fmt.Errorf("installing PHP versions is supported on Ubuntu only")
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: Options{Run: o.Run, Root: o.Root, Out: o.Out}, plat: o.Plat}
	run := func(timeout time.Duration, bin string, args ...string) error {
		res, err := o.Run.Run(ctx, execx.Cmd{Bin: bin, Args: args, Timeout: timeout})
		if err != nil {
			return fmt.Errorf("%s: %w", bin, err)
		}
		if res.Code != 0 {
			return fmt.Errorf("%s failed (exit %d): %s", bin, res.Code, aptReason(res))
		}
		return nil
	}
	// wait for other package runs (unattended upgrades) instead of failing on their lock
	apt := func(args ...string) error {
		return run(15*time.Minute, "apt-get", append([]string{"-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold"}, args...)...)
	}
	// the "php" command used by Composer, cron and shells stays what it was
	cli, _ := os.Readlink(in.path("/etc/alternatives/php"))

	// Composer comes from Ubuntu's own packages, so before the extra repository exists
	if _, err := os.Stat(in.path("/usr/bin/composer")); err != nil {
		if err := apt("install", "-y", "composer", "unzip"); err != nil {
			fmt.Fprintf(o.Out, "WARNING: Composer is not installed: %v\n", err)
		}
	}
	if !phprepo.Added(o.Root) {
		if err := apt("install", "-y", "software-properties-common"); err != nil {
			return err
		}
		if err := run(5*time.Minute, "add-apt-repository", "-y", "ppa:ondrej/php"); err != nil {
			return err
		}
	}
	if err := apt("update"); err != nil {
		return err
	}
	pkgs := []string{"install", "-y", "--no-install-recommends"}
	for _, p := range []string{"fpm", "cli", "mysql", "curl", "mbstring", "xml", "zip", "gd", "intl", "bcmath", "sqlite3"} {
		pkgs = append(pkgs, "php"+o.Version+"-"+p)
	}
	if err := apt(pkgs...); err != nil {
		return err
	}
	if cli != "" {
		if err := run(time.Minute, "update-alternatives", "--set", "php", cli); err != nil {
			fmt.Fprintf(o.Out, "WARNING: could not keep the previous php command: %v\n", err)
		}
	}

	pools := in.path(o.Plat.PHPPoolDir(o.Version))
	if err := os.MkdirAll(pools, 0o755); err != nil {
		return err
	}
	// the idle pool goes in first: PHP-FPM refuses to start without any pool
	if err := writeIdlePool(pools, "/run/php/hostrix-idle-"+o.Version+".sock"); err != nil {
		return err
	}
	www := filepath.Join(pools, "www.conf") // would run as the web server user
	if err := os.Rename(www, www+".disabled-by-hostrix"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := run(time.Minute, o.Plat.PHPBin(o.Version), "-t"); err != nil {
		return err
	}
	unit := o.Plat.PHPService(o.Version)
	if err := run(time.Minute, "systemctl", "enable", unit); err != nil {
		return err
	}
	return run(time.Minute, "systemctl", "restart", unit)
}
