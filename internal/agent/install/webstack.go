package install

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/web"
)

// webStack wires nginx and PHP-FPM to Hostrix: global include + default servers, per-domain
// config directories, removal of the distro's default site and default PHP pool.
func (in *installer) webStack(ctx context.Context) error {
	paths := actions.DefaultPaths()
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{paths.VhostDir, 0o755}, {paths.HtpasswdDir, 0o755}, {paths.CertDir, 0o750}, {paths.LogDir, 0o755},
		{"/etc/nginx/conf.d", 0o755},
	} {
		if err := os.MkdirAll(in.path(d.path), d.mode); err != nil {
			return err
		}
		if err := os.Chmod(in.path(d.path), d.mode); err != nil {
			return err
		}
	}
	acme := filepath.Join(in.cfg.Paths.DataDir, "acme-webroot")
	base, err := web.RenderBaseConf(paths.VhostDir, acme)
	if err != nil {
		return err
	}
	if err := os.WriteFile(in.path("/etc/nginx/conf.d/00-hostrix.conf"), []byte(base), 0o644); err != nil {
		return err
	}
	// the distro's default site would also claim port 80 as default_server
	for _, f := range []string{"/etc/nginx/sites-enabled/default", "/etc/nginx/conf.d/default.conf"} {
		_ = os.Remove(in.path(f))
	}
	// the default PHP pool runs as www-data: every site gets its own per-account pool instead
	pools, _ := filepath.Glob(in.path("/etc/php/*/fpm/pool.d/www.conf"))
	if more, _ := filepath.Glob(in.path("/etc/php-fpm.d/www.conf")); len(more) > 0 {
		pools = append(pools, more...)
	}
	for _, p := range pools {
		if err := os.Rename(p, p+".disabled-by-hostrix"); err != nil {
			return err
		}
	}
	// PHP-FPM refuses to start with zero pools, so keep one inert pool (unprivileged user, root-only
	// socket, at most one on-demand worker) that exists even when no tenant uses PHP.
	sockDir := "/run/php"
	if in.plat.Family == "rhel" {
		sockDir = "/run/php-fpm"
	}
	for _, v := range in.plat.PHPVersions(in.Root) {
		dir := in.path(in.plat.PHPPoolDir(v))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		socket := sockDir + "/hostrix-idle.sock"
		if v != "system" { // each PHP-FPM version is its own server and needs its own socket
			socket = sockDir + "/hostrix-idle-" + v + ".sock"
		}
		if err := writeIdlePool(dir, socket); err != nil {
			return err
		}
	}
	if in.Root != "" {
		return nil
	}
	run := func(bin string, args ...string) error {
		res, err := in.Run.Run(ctx, execx.Cmd{Bin: bin, Args: args, Timeout: time.Minute})
		if err != nil || res.Code != 0 {
			return fmt.Errorf("%s %v failed: %v %s", bin, args, fmt.Sprint(err), res.Stderr)
		}
		return nil
	}
	if err := run("nginx", "-t"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "nginx.service"); err != nil {
		return err
	}
	if err := run("systemctl", "reload-or-restart", "nginx.service"); err != nil {
		return err
	}
	for _, v := range in.plat.PHPVersions("") {
		unit := in.plat.PHPService(v)
		if err := run("systemctl", "enable", unit); err != nil {
			return err
		}
		if err := run("systemctl", "reload-or-restart", unit); err != nil {
			return err
		}
	}
	return nil
}

// writeIdlePool adds the inert pool that keeps a PHP-FPM version startable.
func writeIdlePool(dir, socket string) error {
	idle := fmt.Sprintf("; Managed by Hostrix: keeps PHP-FPM startable when no tenant pools exist.\n[hostrix-idle]\nuser = nobody\n"+
		"listen = %s\nlisten.owner = root\nlisten.group = root\nlisten.mode = 0600\n"+
		"pm = ondemand\npm.max_children = 1\n", socket)
	return os.WriteFile(filepath.Join(dir, "00-hostrix-idle.conf"), []byte(idle), 0o644)
}
