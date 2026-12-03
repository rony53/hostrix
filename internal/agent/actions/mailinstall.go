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

func mailStatus(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	res := proto.MailStatusResult{Supported: mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID)}
	res.State, res.Message = e.installProgress(ctx, e.Paths.MailStateDir, mailRecord, mailUnit)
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
	case "": // never tried here: do not take over a mail setup somebody else made
		b, err := os.ReadFile(filepath.Join(e.Paths.Root, "etc/postfix/main.cf"))
		if err == nil && !strings.HasPrefix(string(b), "# Managed by Hostrix") {
			return nil, perr(proto.CodeConflict, "Postfix is already set up on this server and was not set up by Hostrix; it is left alone")
		}
		if err != nil && !os.IsNotExist(err) {
			return nil, err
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
