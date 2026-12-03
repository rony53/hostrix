package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/install/phprepo"
	"github.com/hostrix/hostrix/internal/proto"
)

type phpState struct {
	State   string    `json:"state"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

func phpStatePath(dir, version string) string { return filepath.Join(dir, version+".json") }

// WritePHPState records the progress of one installation; state "" removes the record.
func WritePHPState(dir, version, state, message string) error {
	p := phpStatePath(dir, version)
	if state == "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := ensureDir(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(phpState{State: state, Message: message, Time: time.Now().UTC()})
	if err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func phpUnit(version string) string { return "hostrix-php-install-" + version }

// phpItem merges what is on disk with the progress record.
func (e *Env) phpItem(ctx context.Context, version string, installed []string) proto.PHPItem {
	item := proto.PHPItem{Version: version, Installed: slices.Contains(installed, version)}
	b, err := os.ReadFile(phpStatePath(e.Paths.PHPStateDir, version))
	var s phpState
	if err != nil || json.Unmarshal(b, &s) != nil {
		return item
	}
	item.State, item.Message = s.State, s.Message
	if s.State == "queued" || s.State == "installing" {
		res, err := e.Run.Run(ctx, execx.Cmd{Bin: "systemctl", Args: []string{"is-active", phpUnit(version) + ".service"}})
		active := err == nil && (res.Code == 0 || strings.TrimSpace(res.Stdout) == "activating")
		if !active && time.Since(s.Time) > 10*time.Second {
			// it may have finished between reading the record and asking about the unit
			if _, err := os.Stat(phpStatePath(e.Paths.PHPStateDir, version)); os.IsNotExist(err) {
				return proto.PHPItem{Version: version, Installed: item.Installed}
			}
			item.State, item.Message = "failed", "the installer stopped before finishing; try again"
		}
	}
	// packages appear before the setup is finished: while there is a record, it is not installed
	item.Installed = false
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
	if err := WritePHPState(e.Paths.PHPStateDir, a.Version, "queued", ""); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemd-run", "--unit="+phpUnit(a.Version), "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "php-install", "--version", a.Version); err != nil {
		_ = WritePHPState(e.Paths.PHPStateDir, a.Version, "failed", "could not start the installer")
		return nil, err
	}
	return proto.ActionResult{}, nil
}
