package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// The firewall's state belongs to the agent. FirewallDir holds
//
//	state.json    the confirmed configuration
//	pending.json  a configuration that is running but will be undone unless confirmed
//	blocks.json   blocked addresses
//	running.nft   the rules last handed to the kernel
//
// FirewallFile holds what is loaded at boot: only ever the confirmed configuration.
const (
	firewallUnit    = "hostrix-firewall.service"
	firewallTimer   = "hostrix-fw-revert"
	firewallConfirm = 90 * time.Second
	nftPath         = "/usr/sbin/nft"
)

type firewallPending struct {
	Config   proto.FirewallConfig `json:"config"`
	Deadline int64                `json:"deadline"`
}

func (e *Env) fwPath(name string) string { return filepath.Join(e.Paths.FirewallDir, name) }

// installedFile reports whether a program or file exists on the server.
func (e *Env) installedFile(path string) bool {
	_, err := os.Stat(filepath.Join(e.Paths.Root+"/", path))
	return err == nil
}

// readState reads one of the state files; a missing file leaves v as it is.
func (e *Env) readState(name string, v any) error {
	b, err := os.ReadFile(e.fwPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (e *Env) writeState(name string, v any) error {
	if err := ensureDir(e.Paths.FirewallDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return txn.WriteFileAtomic(e.fwPath(name), b, 0o600)
}

func (e *Env) fwConfig() (proto.FirewallConfig, error) {
	c := proto.FirewallConfig{ClosedServices: []string{}, Rules: []proto.FirewallRule{}}
	return c, e.readState("state.json", &c)
}

func (e *Env) fwPendingChange() (*firewallPending, error) {
	var p firewallPending
	if err := e.readState("pending.json", &p); err != nil || p.Deadline == 0 {
		return nil, err
	}
	return &p, nil
}

// fwBlocks returns the blocks that have not expired.
func (e *Env) fwBlocks() ([]proto.IPBlock, error) {
	all := []proto.IPBlock{}
	if err := e.readState("blocks.json", &all); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	return slices.DeleteFunc(all, func(b proto.IPBlock) bool { return b.Expires != 0 && b.Expires <= now }), nil
}

// fwPorts asks sshd which ports it really listens on: guessing 22 could lock the administrator out.
func (e *Env) fwPorts(ctx context.Context) fwspec.Ports {
	p := fwspec.Ports{Admin: e.AdminPort, User: e.UserPort}
	if res, err := e.run(ctx, "sshd", "-T"); err == nil {
		for _, line := range strings.Split(res.Stdout, "\n") {
			if v, ok := strings.CutPrefix(line, "port "); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
					p.SSH = append(p.SSH, n)
				}
			}
		}
	}
	if len(p.SSH) == 0 {
		p.SSH = []int{22}
	}
	return p
}

// fwLoad hands rules to the kernel. nft needs rights the agent's sandbox does not have, so it
// runs in a short-lived unit of its own.
func (e *Env) fwLoad(ctx context.Context, rules string) error {
	if err := ensureDir(e.Paths.FirewallDir, 0o700); err != nil {
		return err
	}
	file := e.fwPath("running.nft")
	if err := txn.WriteFileAtomic(file, []byte(rules), 0o600); err != nil {
		return err
	}
	_, err := e.run(ctx, "systemd-run", "--quiet", "--wait", "--pipe", "--collect", nftPath, "-f", file)
	return err
}

func (e *Env) fwApply(ctx context.Context, c proto.FirewallConfig, blocks []proto.IPBlock) error {
	return e.fwLoad(ctx, fwspec.Render(c, blocks, e.fwPorts(ctx), time.Now()))
}

const firewallUnitFile = `# Managed by Hostrix: loads the panel's firewall rules at boot.
[Unit]
Description=Hostrix firewall
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s -f %s

[Install]
WantedBy=sysinit.target
`

// fwPersist makes the confirmed rules survive a reboot, or removes the boot unit if there are none.
func (e *Env) fwPersist(ctx context.Context) error {
	c, err := e.fwConfig()
	if err != nil {
		return err
	}
	blocks, err := e.fwBlocks()
	if err != nil {
		return err
	}
	unit := filepath.Join(e.Paths.SystemdDir, firewallUnit)
	if !c.Enabled && len(blocks) == 0 {
		if _, err := os.Stat(unit); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if _, err := e.run(ctx, "systemctl", "disable", firewallUnit); err != nil {
			return err
		}
		if err := errors.Join(removeIfExists(unit), removeIfExists(e.Paths.FirewallFile)); err != nil {
			return err
		}
		_, err := e.run(ctx, "systemctl", "daemon-reload")
		return err
	}
	if err := txn.WriteFileAtomic(e.Paths.FirewallFile, []byte(fwspec.Render(c, blocks, e.fwPorts(ctx), time.Now())), 0o600); err != nil {
		return err
	}
	if err := txn.WriteFileAtomic(unit, fmt.Appendf(nil, firewallUnitFile, nftPath, e.Paths.FirewallFile), 0o644); err != nil {
		return err
	}
	if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, err = e.run(ctx, "systemctl", "enable", firewallUnit)
	return err
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (e *Env) fwStopTimer(ctx context.Context) {
	// fails when there is no timer, which is fine
	_, _ = e.Run.Run(ctx, cmd("systemctl", "stop", firewallTimer+".timer"))
}

// claimPending takes the pending change away. The undo timer runs in another process, so renaming
// is what decides between it and a confirmation: only one of them gets the file.
func (e *Env) claimPending() (*firewallPending, error) {
	claimed := e.fwPath("claimed.json")
	if err := os.Rename(e.fwPath("pending.json"), claimed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var p firewallPending
	if err := e.readState("claimed.json", &p); err != nil {
		return nil, err
	}
	return &p, os.Remove(claimed)
}

// fwRestore loads the confirmed configuration again. If even that fails, the Hostrix table is
// removed: an open server can be repaired from outside, a locked one cannot.
func (e *Env) fwRestore(ctx context.Context) error {
	c, err := e.fwConfig()
	if err != nil {
		c = proto.FirewallConfig{}
	}
	blocks, _ := e.fwBlocks()
	if err := e.fwApply(ctx, c, blocks); err != nil {
		return errors.Join(err, e.fwLoad(ctx, fwspec.Render(proto.FirewallConfig{}, nil, fwspec.Ports{}, time.Now())))
	}
	return nil
}

// FirewallRevert undoes a change nobody confirmed. The undo timer calls it.
func FirewallRevert(ctx context.Context, e *Env) error {
	p, err := e.claimPending()
	if err != nil || p == nil {
		return err
	}
	return e.fwRestore(ctx)
}

func (e *Env) fwStatus(ctx context.Context) (proto.FirewallStatus, error) {
	st := proto.FirewallStatus{Available: e.installedFile(nftPath), Conflict: e.fwConflict()}
	c, err := e.fwConfig()
	if err != nil {
		return st, err
	}
	p, err := e.fwPendingChange()
	if err != nil {
		return st, err
	}
	// the timer should have undone it; if it did not (it was lost in a reboot), do it now
	if p != nil && time.Now().Unix() > p.Deadline+5 {
		if err := FirewallRevert(ctx, e); err != nil {
			return st, err
		}
		p = nil
	}
	if p != nil {
		c, st.Deadline = p.Config, p.Deadline
	}
	st.Config = c
	st.Services = fwspec.Services(c, e.fwPorts(ctx))
	st.Blocks, err = e.fwBlocks()
	return st, err
}

// fwConflict names another firewall manager whose rules would fight with ours.
func (e *Env) fwConflict() string {
	b, err := os.ReadFile(filepath.Join(e.Paths.Root+"/", "etc/ufw/ufw.conf"))
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.EqualFold(strings.TrimSpace(line), "ENABLED=yes") {
				return "ufw is switched on. Turn it off first with: ufw disable"
			}
		}
	}
	return ""
}

func firewallStatus(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	defer e.Locks.Lock("firewall")()
	return e.fwStatus(ctx)
}

func firewallSet(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FirewallSetArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	c := a.Config
	if err := fwspec.Validate(c); err != nil {
		return nil, err
	}
	if c.ClosedServices == nil {
		c.ClosedServices = []string{}
	}
	if c.Rules == nil {
		c.Rules = []proto.FirewallRule{}
	}
	defer e.Locks.Lock("firewall")()
	if !e.installedFile(nftPath) {
		return nil, perr(proto.CodeInvalid, "nftables is not installed on this server (apt-get install nftables)")
	}
	if msg := e.fwConflict(); msg != "" && c.Enabled {
		return nil, perr(proto.CodeConflict, "%s", msg)
	}
	if p, err := e.fwPendingChange(); err != nil {
		return nil, err
	} else if p != nil {
		return nil, perr(proto.CodeConflict, "a change is waiting: keep it or undo it first")
	}
	blocks, err := e.fwBlocks()
	if err != nil {
		return nil, err
	}
	if !c.Enabled { // switching off, or editing while off, cannot lock anybody out
		if err := e.fwApply(ctx, c, blocks); err != nil {
			return nil, err
		}
		if err := e.writeState("state.json", c); err != nil {
			return nil, err
		}
		if err := e.fwPersist(ctx); err != nil {
			return nil, err
		}
		return e.fwStatus(ctx)
	}
	if err := e.writeState("pending.json", firewallPending{Config: c, Deadline: time.Now().Add(firewallConfirm).Unix()}); err != nil {
		return nil, err
	}
	abort := func(cause error) (any, error) {
		_ = removeIfExists(e.fwPath("pending.json"))
		e.fwStopTimer(ctx)
		return nil, errors.Join(cause, e.fwRestore(ctx))
	}
	// the undo timer exists before the new rules do
	e.fwStopTimer(ctx)
	if _, err := e.run(ctx, "systemd-run", "--unit="+firewallTimer, fmt.Sprintf("--on-active=%ds", int(firewallConfirm.Seconds())), "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "firewall-revert"); err != nil {
		return abort(err)
	}
	if err := e.fwApply(ctx, c, blocks); err != nil {
		return abort(err)
	}
	return e.fwStatus(ctx)
}

func firewallKeep(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	defer e.Locks.Lock("firewall")()
	p, err := e.claimPending()
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, perr(proto.CodeConflict, "there is nothing to confirm; the change may have been undone already")
	}
	e.fwStopTimer(ctx)
	if time.Now().Unix() > p.Deadline {
		if err := e.fwRestore(ctx); err != nil {
			return nil, err
		}
		return nil, perr(proto.CodeConflict, "too late: the change was undone")
	}
	if err := e.writeState("state.json", p.Config); err != nil {
		return nil, errors.Join(err, e.fwRestore(ctx))
	}
	if err := e.fwPersist(ctx); err != nil {
		return nil, err
	}
	return e.fwStatus(ctx)
}

func firewallUndo(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	defer e.Locks.Lock("firewall")()
	e.fwStopTimer(ctx)
	if err := FirewallRevert(ctx, e); err != nil {
		return nil, err
	}
	return e.fwStatus(ctx)
}

// fwSetBlocks saves a new block list and loads it; on failure the old one stays.
func (e *Env) fwSetBlocks(ctx context.Context, old, blocks []proto.IPBlock) error {
	c, err := e.fwConfig()
	if err != nil {
		return err
	}
	if p, err := e.fwPendingChange(); err != nil {
		return err
	} else if p != nil {
		c = p.Config
	}
	if err := e.writeState("blocks.json", blocks); err != nil {
		return err
	}
	if err := e.fwApply(ctx, c, blocks); err != nil {
		return errors.Join(err, e.writeState("blocks.json", old))
	}
	return e.fwPersist(ctx)
}

func firewallBlock(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FirewallBlockArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	cidr, err := fwspec.BlockCIDR(a.CIDR, a.Protect)
	if err != nil {
		return nil, err
	}
	if err := fwspec.Text(a.Reason); err != nil {
		return nil, err
	}
	if a.Minutes < 0 || a.Minutes > 525600 {
		return nil, fmt.Errorf("%w: a temporary block lasts at most a year", validate.ErrInvalid)
	}
	defer e.Locks.Lock("firewall")()
	if !e.installedFile(nftPath) {
		return nil, perr(proto.CodeInvalid, "nftables is not installed on this server (apt-get install nftables)")
	}
	old, err := e.fwBlocks()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	b := proto.IPBlock{CIDR: cidr, Reason: a.Reason, Created: now.Unix()}
	if a.Minutes > 0 {
		b.Expires = now.Add(time.Duration(a.Minutes) * time.Minute).Unix()
	}
	blocks := slices.DeleteFunc(slices.Clone(old), func(x proto.IPBlock) bool { return x.CIDR == cidr })
	if blocks = append(blocks, b); len(blocks) > fwspec.MaxBlocks {
		return nil, perr(proto.CodeConflict, "at most %d blocked addresses; block whole networks instead", fwspec.MaxBlocks)
	}
	if err := e.fwSetBlocks(ctx, old, blocks); err != nil {
		return nil, err
	}
	return e.fwStatus(ctx)
}

// firewallUnblock lifts a block everywhere: here, in Fail2ban and in CrowdSec.
func firewallUnblock(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FirewallUnblockArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	cidr, err := fwspec.BlockCIDR(a.CIDR, "")
	if err != nil {
		return nil, err
	}
	defer e.Locks.Lock("firewall")()
	old, err := e.fwBlocks()
	if err != nil {
		return nil, err
	}
	blocks := slices.DeleteFunc(slices.Clone(old), func(x proto.IPBlock) bool { return x.CIDR == cidr })
	if len(blocks) != len(old) {
		if err := e.fwSetBlocks(ctx, old, blocks); err != nil {
			return nil, err
		}
	}
	e.unbanElsewhere(ctx, netip.MustParsePrefix(cidr))
	return e.fwStatus(ctx)
}

// unbanElsewhere asks the other guards to forget an address. They report an error for an address
// they never banned, so failures are not passed on.
func (e *Env) unbanElsewhere(ctx context.Context, p netip.Prefix) {
	target, kind := p.String(), "--range"
	if p.IsSingleIP() {
		target, kind = p.Addr().String(), "--ip"
	}
	if e.installedFile("usr/bin/fail2ban-client") {
		_, _ = e.Run.Run(ctx, cmd("fail2ban-client", "unban", target))
	}
	if e.installedFile("usr/bin/cscli") {
		_, _ = e.Run.Run(ctx, cmd("cscli", "decisions", "delete", kind, target))
	}
}
