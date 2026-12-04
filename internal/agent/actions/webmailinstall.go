package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
)

// WebmailRecord is the name of webmail's progress record, kept beside the mail server's.
const WebmailRecord = "webmail"

const webmailUnit = "hostrix-webmail-install"

// ErrForeignRoundcube is why Hostrix does not touch a Roundcube it did not set up.
var ErrForeignRoundcube = errors.New("Roundcube is already in use on this server and was not set up by Hostrix; it is left alone") //nolint:staticcheck // ST1005: Roundcube is a product name

// ForeignRoundcube returns ErrForeignRoundcube if the settings in conf were not written by Hostrix
// and Hostrix never started on webmail here (webmailDir is absent). After a failed attempt of its
// own, the package's default settings are in place but so is webmailDir.
func ForeignRoundcube(conf, webmailDir string) error {
	b, err := os.ReadFile(conf)
	if os.IsNotExist(err) || (err == nil && strings.Contains(string(b), "Managed by Hostrix")) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(webmailDir); !os.IsNotExist(err) {
		return err
	}
	return ErrForeignRoundcube
}

func webmailStatus(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	res := proto.WebmailStatusResult{Supported: mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID)}
	res.State, res.Message = e.installProgress(ctx, e.Paths.MailStateDir, WebmailRecord, webmailUnit)
	return res, nil
}

// webmailInstallStart adds webmail to a server whose mail server Hostrix set up.
func webmailInstallStart(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	if !mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID) {
		return nil, perr(proto.CodeInvalid, "webmail is supported on Ubuntu 24.04 only")
	}
	defer e.Locks.Lock("mail-install")()
	switch state, _ := e.installProgress(ctx, e.Paths.MailStateDir, mailRecord, mailUnit); state {
	case "", "done":
	default:
		return nil, perr(proto.CodeConflict, "the mail server is not fully installed yet; finish that first")
	}
	dovecot, err := os.ReadFile(filepath.Join(e.Paths.Root, "etc/dovecot/dovecot.conf"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if _, serr := os.Stat(e.Paths.MailDB); serr != nil || !strings.HasPrefix(string(dovecot), "# Managed by Hostrix") {
		return nil, perr(proto.CodeConflict, "webmail needs the mail server that Hostrix sets up; install that first")
	}
	switch state, _ := e.installProgress(ctx, e.Paths.MailStateDir, WebmailRecord, webmailUnit); state {
	case "queued", "installing":
		return nil, perr(proto.CodeConflict, "webmail is already being installed")
	case "done":
		return nil, perr(proto.CodeConflict, "webmail is already installed")
	}
	if err := ForeignRoundcube(filepath.Join(e.Paths.Root, "etc/roundcube/config.inc.php"), e.Paths.WebmailDir); errors.Is(err, ErrForeignRoundcube) {
		return nil, perr(proto.CodeConflict, "%s", err)
	} else if err != nil {
		return nil, err
	}
	if err := QueueWebmail(ctx, e.Run, e.Paths); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

// QueueWebmail starts the installation of webmail in its own unit, outside the agent's sandbox.
func QueueWebmail(ctx context.Context, run execx.Runner, p Paths) error {
	if err := WriteInstallState(p.MailStateDir, WebmailRecord, "queued", ""); err != nil {
		return err
	}
	res, err := run.Run(ctx, execx.Cmd{Bin: "systemd-run", Timeout: time.Minute,
		Args: []string{"--unit=" + webmailUnit, "--collect", filepath.Join(p.BinDir, "hostrix-agent"), "webmail-install"}})
	if err == nil && res.Code != 0 {
		err = fmt.Errorf("systemd-run failed: %s", strings.TrimSpace(res.Stderr))
	}
	if err != nil {
		_ = WriteInstallState(p.MailStateDir, WebmailRecord, "failed", "could not start the installer")
	}
	return err
}
