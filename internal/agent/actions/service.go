package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

func cmd(bin string, args ...string) execx.Cmd { return execx.Cmd{Bin: bin, Args: args} }

var serviceOps = map[string]bool{"start": true, "stop": true, "restart": true, "reload": true}

// protected units may be inspected but never stopped/restarted through the panel: stopping
// the agent would strand the panel, and the API restarts itself via the updater (Phase 7).
var protected = map[string]bool{"hostrix-agent": true, "hostrix-api": true}

func serviceStatus(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	var out proto.ServiceStatusResult
	for _, name := range platform.ServiceNames() {
		unit, ok := e.Plat.Unit(name)
		if !ok {
			continue
		}
		res, err := e.Run.Run(ctx, cmd("systemctl", "is-active", unit))
		state := "unknown"
		if err == nil {
			if s := strings.TrimSpace(res.Stdout); s != "" {
				state = s
			}
		}
		if state != "active" && !e.unitExists(ctx, unit) {
			continue // not installed (e.g. mail services before the mail stack): nothing to show or start
		}
		// stopped is normal for nftables.service, and starting it would flush the panel's firewall
		// and the guards' bans: the firewall is managed on the Server Protection page
		if name == "nftables" && state != "active" {
			continue
		}
		out.Services = append(out.Services, proto.ServiceState{Name: name, Unit: unit, Active: state})
	}
	return out, nil
}

// unitExists asks systemd whether a unit is installed. When in doubt it reports true, so a
// service is never hidden because of a failing query.
func (e *Env) unitExists(ctx context.Context, unit string) bool {
	res, err := e.Run.Run(ctx, cmd("systemctl", "show", "--property=LoadState", "--value", unit))
	return err != nil || strings.TrimSpace(res.Stdout) != "not-found"
}

func serviceControl(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.ServiceControlArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	unit, ok := e.Plat.Unit(a.Name)
	if !ok {
		return nil, fmt.Errorf("%w: unknown service %q", validate.ErrInvalid, a.Name)
	}
	if !serviceOps[a.Op] {
		return nil, fmt.Errorf("%w: op must be start|stop|restart|reload", validate.ErrInvalid)
	}
	if protected[a.Name] {
		return nil, perr(proto.CodeForbidden, "%s cannot be controlled from the panel", a.Name)
	}
	defer e.Locks.Lock("service:" + a.Name)()
	if _, err := e.run(ctx, "systemctl", a.Op, unit); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}
