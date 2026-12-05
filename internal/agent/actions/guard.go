package actions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/guardfiles"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	maxBanned = 500
	maxEvents = 100
	auditTail = 512 << 10 // how much of the ModSecurity log is read
)

// guardPrograms is the file that shows a guard is installed.
var guardPrograms = map[string]string{
	proto.ToolFail2ban:    "usr/bin/fail2ban-client",
	proto.ToolCrowdSec:    "usr/bin/cscli",
	proto.ToolModSecurity: "usr/lib/nginx/modules/ngx_http_modsecurity_module.so",
}

// guardUnits lists the units of a guard that can be switched, in the order they stop.
var guardUnits = map[string][]string{
	proto.ToolFail2ban: {"fail2ban.service"},
	proto.ToolCrowdSec: {"crowdsec-firewall-bouncer.service", "crowdsec.service"},
}

func guardUnit(tool string) string { return "hostrix-guard-" + tool }

// guardSupported: the packages and file layout have been tried on Ubuntu 24.04.
func (e *Env) guardSupported() bool {
	return mailspec.PanelInstallSupported(e.Plat.ID, e.Plat.VersionID)
}

// guardSettings reads saved settings, leaving the defaults if there are none.
func (e *Env) guardSettings(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(e.Paths.GuardDir, name+".settings"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (e *Env) saveGuardSettings(name string, v any) error {
	if err := ensureDir(e.Paths.GuardDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return txn.WriteFileAtomic(filepath.Join(e.Paths.GuardDir, name+".settings"), b, 0o600)
}

func (e *Env) output(ctx context.Context, bin string, args ...string) string {
	res, err := e.Run.Run(ctx, cmd(bin, args...))
	if err != nil {
		return ""
	}
	return res.Stdout
}

func (e *Env) guardTool(ctx context.Context, tool, unit string) proto.GuardTool {
	t := proto.GuardTool{Installed: e.installedFile(guardPrograms[tool])}
	t.State, t.Message = e.installProgress(ctx, e.Paths.GuardDir, tool, guardUnit(tool))
	if t.Installed {
		t.Running = strings.TrimSpace(e.output(ctx, "systemctl", "is-active", unit)) == "active"
	}
	return t
}

func (e *Env) fail2banJails(ctx context.Context) []proto.Fail2banJail {
	jails := []proto.Fail2banJail{}
	for _, line := range strings.Split(e.output(ctx, "fail2ban-client", "status"), "\n") {
		_, list, ok := strings.Cut(line, "Jail list:")
		if !ok {
			continue
		}
		for _, name := range strings.Split(list, ",") {
			if name = strings.TrimSpace(name); name == "" || strings.HasPrefix(name, "-") {
				continue
			}
			j := proto.Fail2banJail{Name: name, Banned: []string{}}
			for _, l := range strings.Split(e.output(ctx, "fail2ban-client", "status", name), "\n") {
				if _, v, ok := strings.Cut(l, "Currently failed:"); ok {
					j.Failed, _ = strconv.Atoi(strings.TrimSpace(v))
				}
				if _, v, ok := strings.Cut(l, "Banned IP list:"); ok {
					j.Banned = append(j.Banned, strings.Fields(v)...)
				}
			}
			if len(j.Banned) > maxBanned {
				j.Banned = j.Banned[:maxBanned]
			}
			jails = append(jails, j)
		}
	}
	return jails
}

// crowdsecDecisions lists what this server decided itself; the community list is far too long to show.
func (e *Env) crowdsecDecisions(ctx context.Context) []proto.CrowdSecDecision {
	out := []proto.CrowdSecDecision{}
	var alerts []struct {
		Decisions []struct {
			Value    string `json:"value"`
			Scenario string `json:"scenario"`
			Duration string `json:"duration"`
		} `json:"decisions"`
	}
	if json.Unmarshal([]byte(e.output(ctx, "cscli", "decisions", "list", "-o", "json")), &alerts) != nil {
		return out
	}
	for _, a := range alerts {
		for _, d := range a.Decisions {
			if len(out) < maxBanned {
				out = append(out, proto.CrowdSecDecision{Value: d.Value, Reason: d.Scenario, Duration: d.Duration})
			}
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// wafEvents reads the newest entries of ModSecurity's log, newest first.
func (e *Env) wafEvents() []proto.WAFEvent {
	events := []proto.WAFEvent{}
	f, err := os.Open(filepath.Join(e.Paths.Root+"/", fwspec.WAFAuditLog))
	if err != nil {
		return events
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err == nil && st.Size() > auditTail {
		if _, err := f.Seek(-auditTail, io.SeekEnd); err != nil {
			return events
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, auditTail))
	if err != nil {
		return events
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, auditTail)
	for sc.Scan() {
		var entry struct {
			Transaction struct {
				ClientIP string `json:"client_ip"`
				Time     string `json:"time_stamp"`
				Request  struct {
					URI string `json:"uri"`
				} `json:"request"`
				Response struct {
					Code int `json:"http_code"`
				} `json:"response"`
				Producer struct {
					Engine string `json:"secrules_engine"`
				} `json:"producer"`
				Messages []struct {
					Message string `json:"message"`
					Details struct {
						RuleID string `json:"ruleId"`
						Data   string `json:"data"`
					} `json:"details"`
				} `json:"messages"`
			} `json:"transaction"`
		}
		if json.Unmarshal(sc.Bytes(), &entry) != nil {
			continue // the first line of the tail is usually cut off
		}
		t := entry.Transaction
		ev := proto.WAFEvent{Time: t.Time, IP: t.ClientIP, URI: clip(t.Request.URI, 200), Blocked: t.Producer.Engine == "Enabled" && t.Response.Code == 403}
		for _, m := range t.Messages {
			id, _ := strconv.Atoi(m.Details.RuleID)
			switch {
			case id == 100002:
				ev.Host = clip(m.Details.Data, 100)
			case ev.RuleID == 0 && id != 949110 && id != 980130: // those two only add up the scores
				ev.RuleID, ev.Message = id, clip(m.Message, 200)
			}
		}
		if ev.RuleID != 0 {
			events = append(events, ev)
		}
	}
	slices.Reverse(events)
	if len(events) > maxEvents {
		events = events[:maxEvents]
	}
	return events
}

func (e *Env) guardStatus(ctx context.Context) (proto.GuardStatus, error) {
	st := proto.GuardStatus{Supported: e.guardSupported()}
	f := &st.Fail2ban
	f.GuardTool = e.guardTool(ctx, proto.ToolFail2ban, "fail2ban.service")
	f.Settings, f.Jails = fwspec.DefaultFail2ban(), []proto.Fail2banJail{}
	if f.Running {
		f.Jails = e.fail2banJails(ctx)
	}
	c := &st.CrowdSec
	c.GuardTool = e.guardTool(ctx, proto.ToolCrowdSec, "crowdsec.service")
	c.Decisions = []proto.CrowdSecDecision{}
	if c.Running {
		c.Decisions = e.crowdsecDecisions(ctx)
	}
	w := &st.WAF
	w.GuardTool = e.guardTool(ctx, proto.ToolModSecurity, "nginx.service")
	w.Settings = proto.WAFSettings{Mode: "off", DisabledRules: []int{}}
	w.Events = []proto.WAFEvent{}
	if e.installedFile(fwspec.WAFEnableFile) { // as the installer left it, until settings are saved
		w.Settings = fwspec.DefaultWAF()
	}
	if w.Installed {
		w.Events = e.wafEvents()
	}
	return st, errors.Join(e.guardSettings(proto.ToolFail2ban, &f.Settings), e.guardSettings(proto.ToolModSecurity, &w.Settings))
}

// wafState tells whoever manages a website whether there is a web firewall and what it does.
func wafState(_ context.Context, e *Env, _ json.RawMessage) (any, error) {
	st := proto.WAFState{Installed: e.installedFile(guardPrograms[proto.ToolModSecurity])}
	s := proto.WAFSettings{Mode: "off"}
	if e.installedFile(fwspec.WAFEnableFile) { // as the installer left it, until settings are saved
		s = fwspec.DefaultWAF()
	}
	err := e.guardSettings(proto.ToolModSecurity, &s)
	st.Mode = s.Mode
	return st, err
}

func guardStatusAction(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	return e.guardStatus(ctx)
}

// guardInstall starts an installation in its own unit, outside the agent's sandbox.
func guardInstall(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.GuardInstallArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if guardPrograms[a.Tool] == "" {
		return nil, fmt.Errorf("%w: unknown tool %q", validate.ErrInvalid, a.Tool)
	}
	if !e.guardSupported() {
		return nil, perr(proto.CodeInvalid, "installing protection from the panel is supported on Ubuntu 24.04 only")
	}
	defer e.Locks.Lock("guard-install")()
	switch state, _ := e.installProgress(ctx, e.Paths.GuardDir, a.Tool, guardUnit(a.Tool)); {
	case state == "queued" || state == "installing":
		return nil, perr(proto.CodeConflict, "%s is already being installed", a.Tool)
	case state == "" && e.installedFile(guardPrograms[a.Tool]): // somebody set it up themselves
		return nil, perr(proto.CodeConflict, "%s is already installed on this server and was not set up by Hostrix; it is left alone", a.Tool)
	case state == "done":
		return nil, perr(proto.CodeConflict, "%s is already installed", a.Tool)
	}
	if err := WriteInstallState(e.Paths.GuardDir, a.Tool, "queued", ""); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemd-run", "--unit="+guardUnit(a.Tool), "--collect",
		filepath.Join(e.Paths.BinDir, "hostrix-agent"), "guard-install", "--tool", a.Tool); err != nil {
		_ = WriteInstallState(e.Paths.GuardDir, a.Tool, "failed", "could not start the installer")
		return nil, err
	}
	return e.guardStatus(ctx)
}

func guardControl(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.GuardControlArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	units := slices.Clone(guardUnits[a.Tool])
	if units == nil {
		return nil, fmt.Errorf("%w: %q cannot be switched this way", validate.ErrInvalid, a.Tool)
	}
	defer e.Locks.Lock("guard:" + a.Tool)()
	if !e.installedFile(guardPrograms[a.Tool]) {
		return nil, perr(proto.CodeNotFound, "%s is not installed", a.Tool)
	}
	op := "disable"
	if a.On {
		op = "enable"
		slices.Reverse(units) // the engine before the part that blocks for it
	}
	if _, err := e.run(ctx, "systemctl", append([]string{op, "--now"}, units...)...); err != nil {
		return nil, err
	}
	return e.guardStatus(ctx)
}

func fail2banSet(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var s proto.Fail2banSettings
	if err := decode(raw, &s); err != nil {
		return nil, err
	}
	if err := fwspec.ValidateFail2ban(s); err != nil {
		return nil, err
	}
	if s.Ignore == nil {
		s.Ignore = []string{}
	}
	defer e.Locks.Lock("guard:" + proto.ToolFail2ban)()
	if !e.installedFile(guardPrograms[proto.ToolFail2ban]) {
		return nil, perr(proto.CodeNotFound, "Fail2ban is not installed")
	}
	tx := &txn.Tx{}
	err := guardfiles.Fail2ban(tx, e.Paths.Root, s, e.AdminPort, e.UserPort)
	if err == nil {
		_, err = e.run(ctx, "fail2ban-client", "-t")
	}
	if err == nil && strings.TrimSpace(e.output(ctx, "systemctl", "is-active", "fail2ban.service")) == "active" {
		_, err = e.run(ctx, "systemctl", "restart", "fail2ban.service")
	}
	if err == nil {
		err = e.saveGuardSettings(proto.ToolFail2ban, s)
	}
	if err != nil {
		return nil, errors.Join(err, tx.Rollback())
	}
	return e.guardStatus(ctx)
}

// applyWAF writes the web firewall's configuration and makes nginx load it, if nginx accepts it.
// The caller holds the "web" lock and rolls tx back on failure.
func (e *Env) applyWAF(ctx context.Context, tx *txn.Tx, s proto.WAFSettings) error {
	if err := guardfiles.WAF(tx, e.Paths.Root, s); err != nil {
		return err
	}
	c := cmd("nginx", "-t")
	c.Timeout = 90 * time.Second // loading the rule set takes a few seconds
	res, err := e.Run.Run(ctx, c)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return perr(proto.CodeInvalid, "nginx refused the configuration: %s", clip(strings.TrimSpace(res.Stderr), 600))
	}
	_, err = e.run(ctx, "systemctl", "reload", "nginx.service")
	return err
}

// RefreshWAF rewrites the web firewall's configuration when this version writes it differently
// from the one on disk: an update replaces only the programs.
func RefreshWAF(ctx context.Context, e *Env) error {
	defer e.Locks.Lock("web")()
	if !e.installedFile(guardPrograms[proto.ToolModSecurity]) || !e.installedFile(fwspec.WAFEnableFile) {
		return nil
	}
	s := fwspec.DefaultWAF()
	if err := e.guardSettings(proto.ToolModSecurity, &s); err != nil {
		return err
	}
	if err := fwspec.ValidateWAF(s); err != nil {
		return err
	}
	old, err := os.ReadFile(filepath.Join(e.Paths.Root, fwspec.WAFConfigFile))
	if s.Mode == "off" || (err == nil && string(old) == fwspec.WAFConfig(s)) {
		return nil
	}
	tx := &txn.Tx{}
	if err := e.applyWAF(ctx, tx, s); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return nil
}

func wafSet(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var s proto.WAFSettings
	if err := decode(raw, &s); err != nil {
		return nil, err
	}
	if err := fwspec.ValidateWAF(s); err != nil {
		return nil, err
	}
	if s.DisabledRules == nil {
		s.DisabledRules = []int{}
	}
	defer e.Locks.Lock("web")() // nginx must not be checked and reloaded by two changes at once
	if !e.installedFile(guardPrograms[proto.ToolModSecurity]) {
		return nil, perr(proto.CodeNotFound, "ModSecurity is not installed")
	}
	tx := &txn.Tx{}
	err := e.applyWAF(ctx, tx, s)
	if err == nil {
		err = e.saveGuardSettings(proto.ToolModSecurity, s)
	}
	if err != nil {
		return nil, errors.Join(err, tx.Rollback())
	}
	return e.guardStatus(ctx)
}
