package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
)

const (
	mailRecord = MailRecord
	mailUnit   = "hostrix-mail-install"
)

// MailRecord is the name of the mail server's progress record.
const MailRecord = "mail"

// MailUpgradeRecord is the progress record of adding features to an installed mail server.
const (
	MailUpgradeRecord = "mail-features"
	mailUpgradeUnit   = "hostrix-mail-upgrade"
)

// mailUpgradeStart adds this version's features to the mail server Hostrix installed earlier.
func mailUpgradeStart(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	if !mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID) {
		return nil, perr(proto.CodeInvalid, "updating the mail server from the panel is supported on Ubuntu 24.04 only")
	}
	if !e.ownMailServer() {
		return nil, perr(proto.CodeConflict, "there is no mail server set up by Hostrix to update")
	}
	defer e.Locks.Lock("mail-install")()
	if state, _ := e.installProgress(ctx, e.Paths.MailStateDir, MailUpgradeRecord, mailUpgradeUnit); state == "queued" || state == "installing" {
		return nil, perr(proto.CodeConflict, "the mail server is already being updated")
	}
	if e.mailFeatures() {
		return nil, perr(proto.CodeConflict, "the mail server is up to date")
	}
	if err := WriteInstallState(e.Paths.MailStateDir, MailUpgradeRecord, "queued", ""); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemd-run", "--unit="+mailUpgradeUnit, "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "mail-upgrade"); err != nil {
		_ = WriteInstallState(e.Paths.MailStateDir, MailUpgradeRecord, "failed", "could not start the update")
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func (e *Env) ownMailServer() bool {
	b, err := os.ReadFile(filepath.Join(e.Paths.Root, "etc/postfix/main.cf"))
	return err == nil && strings.HasPrefix(string(b), "# Managed by Hostrix")
}

func mailStatus(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	res := proto.MailStatusResult{Supported: mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID)}
	res.State, res.Message = e.installProgress(ctx, e.Paths.MailStateDir, mailRecord, mailUnit)
	res.Features = e.mailFeatures()
	res.UpgradeState, res.UpgradeMessage = e.installProgress(ctx, e.Paths.MailStateDir, MailUpgradeRecord, mailUpgradeUnit)
	return res, nil
}

// mailInstallStart starts the installation in its own unit, outside the agent's sandbox.
func mailInstallStart(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.MailInstallArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := mailspec.ServerName(a.Host); err != nil {
		return nil, err
	}
	if !mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID) {
		return nil, perr(proto.CodeInvalid, "installing the mail server from the panel is supported on Ubuntu 24.04 only")
	}
	defer e.Locks.Lock("mail-install")()
	switch state, _ := e.installProgress(ctx, e.Paths.MailStateDir, mailRecord, mailUnit); state {
	case "queued", "installing":
		return nil, perr(proto.CodeConflict, "the mail server is already being installed")
	case "done":
		return nil, perr(proto.CodeConflict, "the mail server is already installed")
	case "": // never tried here: do not take over what somebody else set up
		name, err := foreignMailSetup(e.Paths.Root)
		if err != nil {
			return nil, err
		}
		if name != "" {
			return nil, perr(proto.CodeConflict, "%s is already in use on this server and was not set up by Hostrix; it is left alone", name)
		}
	}
	if err := WriteInstallState(e.Paths.MailStateDir, mailRecord, "queued", ""); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemd-run", "--unit="+mailUnit, "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "mail-install", "--host", a.Host); err != nil {
		_ = WriteInstallState(e.Paths.MailStateDir, mailRecord, "failed", "could not start the installer")
		return nil, err
	}
	return proto.ActionResult{}, nil
}
