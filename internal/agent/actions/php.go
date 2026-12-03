package actions

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/hostrix/hostrix/internal/agent/install/phprepo"
	"github.com/hostrix/hostrix/internal/proto"
)

func phpUnit(version string) string { return "hostrix-php-install-" + version }

// phpItem merges what is on disk with the progress record.
func (e *Env) phpItem(ctx context.Context, version string, installed []string) proto.PHPItem {
	item := proto.PHPItem{Version: version, Installed: slices.Contains(installed, version)}
	item.State, item.Message = e.installProgress(ctx, e.Paths.PHPStateDir, version, phpUnit(version))
	if item.State != "" {
		item.Installed = false // packages appear before the setup is finished
	}
	return item
}

func phpCatalog(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	installed := e.Plat.PHPVersions(e.Paths.Root)
	res := proto.PHPCatalogResult{Supported: e.Plat.ID == "ubuntu", RepoAdded: phprepo.Added(e.Paths.Root)}
	for _, v := range proto.InstallablePHP {
		res.Items = append(res.Items, e.phpItem(ctx, v, installed))
	}
	return res, nil
}

// phpInstall starts the installation in its own unit, outside the agent's sandbox. The installer
// takes a lock, so several requested versions are installed one after another.
func phpInstall(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.PHPInstallArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if !slices.Contains(proto.InstallablePHP, a.Version) {
		return nil, perr(proto.CodeInvalid, "this PHP version cannot be installed from the panel")
	}
	if e.Plat.ID != "ubuntu" {
		return nil, perr(proto.CodeInvalid, "installing PHP versions is supported on Ubuntu only")
	}
	defer e.Locks.Lock("php-install")()
	item := e.phpItem(ctx, a.Version, e.Plat.PHPVersions(e.Paths.Root))
	if item.Installed {
		return nil, perr(proto.CodeConflict, "PHP %s is already installed", a.Version)
	}
	if item.State == "queued" || item.State == "installing" {
		return nil, perr(proto.CodeConflict, "PHP %s is already being installed", a.Version)
	}
	if err := WriteInstallState(e.Paths.PHPStateDir, a.Version, "queued", ""); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemd-run", "--unit="+phpUnit(a.Version), "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "php-install", "--version", a.Version); err != nil {
		_ = WriteInstallState(e.Paths.PHPStateDir, a.Version, "failed", "could not start the installer")
		return nil, err
	}
	return proto.ActionResult{}, nil
}
