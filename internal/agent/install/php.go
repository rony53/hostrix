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

// With the repository added, its newer unversioned packages would otherwise win: a re-run of the
// panel installer ("apt-get install php-fpm ...") would silently add the newest PHP. Versioned
// packages and php-common stay installable from it.
const ondrejPin = `# Managed by Hostrix: unversioned PHP packages stay the distribution's.
Package: php php-fpm php-cli php-cgi php-dev php-mysql php-curl php-mbstring php-xml php-zip php-gd php-intl php-bcmath php-sqlite3 libapache2-mod-php
Pin: release o=LP-PPA-ondrej-php
Pin-Priority: -1
`

// InstallPHP installs one version from ppa:ondrej/php and wires it up the way the panel installer
// wires the distribution's PHP.
func InstallPHP(ctx context.Context, o PHPOptions) (err error) {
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
		return run(45*time.Minute, "apt-get", append([]string{"-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold"}, args...)...)
	}
	// the "php" command used by Composer, cron and shells stays what it was
	cli, _ := os.Readlink(in.path("/etc/alternatives/php"))

	// a run that was killed in the middle of apt leaves dpkg unfinished, and apt refuses to go on
	if err := run(15*time.Minute, "dpkg", "--force-confold", "--configure", "-a"); err != nil {
		fmt.Fprintf(o.Out, "WARNING: could not finish earlier package work: %v\n", err)
	}
	pin := in.path("/etc/apt/preferences.d/hostrix-ondrej-php")
	if err := os.MkdirAll(filepath.Dir(pin), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(pin, []byte(ondrejPin), 0o644); err != nil {
		return err
	}
	// Composer comes from Ubuntu's own packages, so before the extra repository exists
	if !exists(in.path("/usr/bin/composer")) && !exists(in.path("/usr/local/bin/composer")) {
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
	unit := o.Plat.PHPService(o.Version)
	pools := in.path(o.Plat.PHPPoolDir(o.Version))
	www := filepath.Join(pools, "www.conf") // would run as the web server user
	disableWWW := func() error {
		if err := os.Rename(www, www+".disabled-by-hostrix"); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	// the package starts its service with the stock pool; do not leave that behind if setup fails
	defer func() {
		if err == nil {
			return
		}
		_ = disableWWW()
		_ = run(time.Minute, "systemctl", "disable", "--now", unit)
	}()
	if err := apt(pkgs...); err != nil {
		return err
	}
	if cli != "" {
		if err := run(time.Minute, "update-alternatives", "--set", "php", cli); err != nil {
			fmt.Fprintf(o.Out, "WARNING: could not keep the previous php command: %v\n", err)
		}
	}

	if err := os.MkdirAll(pools, 0o755); err != nil {
		return err
	}
	// the idle pool goes in first: PHP-FPM refuses to start without any pool
	if err := writeIdlePool(pools, "/run/php/hostrix-idle-"+o.Version+".sock"); err != nil {
		return err
	}
	if err := disableWWW(); err != nil {
		return err
	}
	if err := run(time.Minute, o.Plat.PHPBin(o.Version), "-t"); err != nil {
		return err
	}
	if err := run(time.Minute, "systemctl", "enable", unit); err != nil {
		return err
	}
	return run(time.Minute, "systemctl", "restart", unit)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
