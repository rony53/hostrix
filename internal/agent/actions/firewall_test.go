package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

// fwEnv is a server with nftables installed. nft is run through systemd-run; the fake records the call.
func fwEnv(t *testing.T) (*Env, *fakeRunner) {
	e, f := testEnv(t)
	root := t.TempDir()
	e.Paths.Root = root
	e.Paths.FirewallDir = filepath.Join(root, "var/lib/hostrix-firewall")
	e.Paths.FirewallFile = filepath.Join(root, "etc/hostrix/firewall.nft")
	e.AdminPort, e.UserPort = 2087, 2083
	mustWrite(t, filepath.Join(root, "usr/sbin/nft"), "")
	if err := os.MkdirAll(filepath.Dir(e.Paths.FirewallFile), 0o755); err != nil {
		t.Fatal(err)
	}
	return e, f
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func act(t *testing.T, e *Env, action string, args any) (proto.FirewallStatus, *proto.Error) {
	t.Helper()
	b, _ := json.Marshal(args)
	r := Dispatch(context.Background(), e, Registry(), &proto.Request{Action: action, Args: b, Actor: proto.Actor{Role: "admin"}})
	var st proto.FirewallStatus
	if r.OK {
		_ = json.Unmarshal(r.Result, &st)
	}
	return st, r.Error
}

func running(t *testing.T, e *Env) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.Paths.FirewallDir, "running.nft"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var enable = proto.FirewallSetArgs{Config: proto.FirewallConfig{Enabled: true}}

func TestFirewallNeedsConfirmation(t *testing.T) {
	e, f := fwEnv(t)
	st, err := act(t, e, proto.ActFirewallSet, enable)
	if err != nil {
		t.Fatal(err)
	}
	if st.Deadline <= time.Now().Unix() || !st.Config.Enabled {
		t.Fatalf("status: %+v", st)
	}
	if f.called("systemd-run --unit=hostrix-fw-revert --on-active=90s") != 1 {
		t.Fatalf("no undo timer: %v", f.calls)
	}
	if !strings.Contains(running(t, e), "policy drop") {
		t.Error("rules not applied")
	}
	if _, statErr := os.Stat(e.Paths.FirewallFile); statErr == nil {
		t.Error("an unconfirmed change must not survive a reboot")
	}
	if _, err := act(t, e, proto.ActFirewallSet, enable); err == nil || err.Code != proto.CodeConflict {
		t.Errorf("second change while waiting: %v", err)
	}
	st, err = act(t, e, proto.ActFirewallConfirm, struct{}{})
	if err != nil || st.Deadline != 0 || !st.Config.Enabled {
		t.Fatalf("confirm: %+v %v", st, err)
	}
	boot, _ := os.ReadFile(e.Paths.FirewallFile)
	if !strings.Contains(string(boot), "policy drop") || f.called("systemctl enable hostrix-firewall.service") != 1 {
		t.Errorf("not made permanent: %q %v", boot, f.calls)
	}
	if f.called("systemctl stop hostrix-fw-revert.timer") == 0 {
		t.Error("undo timer not stopped")
	}
}

func TestFirewallUndo(t *testing.T) {
	e, _ := fwEnv(t)
	if _, err := act(t, e, proto.ActFirewallSet, enable); err != nil {
		t.Fatal(err)
	}
	st, err := act(t, e, proto.ActFirewallRevert, struct{}{})
	if err != nil || st.Config.Enabled || st.Deadline != 0 {
		t.Fatalf("revert: %+v %v", st, err)
	}
	if strings.Contains(running(t, e), "chain") {
		t.Errorf("rules still loaded:\n%s", running(t, e))
	}
	if _, err := act(t, e, proto.ActFirewallConfirm, struct{}{}); err == nil {
		t.Error("confirmed after undo")
	}
}

func TestFirewallLateConfirmationIsRefused(t *testing.T) {
	e, _ := fwEnv(t)
	if _, err := act(t, e, proto.ActFirewallSet, enable); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(e.Paths.FirewallDir, "pending.json"), `{"config":{"enabled":true},"deadline":1}`)
	if _, err := act(t, e, proto.ActFirewallConfirm, struct{}{}); err == nil || err.Code != proto.CodeConflict {
		t.Fatalf("confirm: %v", err)
	}
	if st, _ := act(t, e, proto.ActFirewallStatus, struct{}{}); st.Config.Enabled {
		t.Error("still enabled")
	}
}

func TestFirewallRefusesToRunBesideUFW(t *testing.T) {
	e, f := fwEnv(t)
	mustWrite(t, filepath.Join(e.Paths.Root, "etc/ufw/ufw.conf"), "# comment\nENABLED=yes\n")
	if _, err := act(t, e, proto.ActFirewallSet, enable); err == nil || !strings.Contains(err.Message, "ufw") {
		t.Fatalf("got %v", err)
	}
	if f.called("systemd-run") != 0 {
		t.Errorf("something ran: %v", f.calls)
	}
}

func TestFirewallFailedApplyChangesNothing(t *testing.T) {
	e, f := fwEnv(t)
	f.failOn = "systemd-run --quiet --wait"
	if _, err := act(t, e, proto.ActFirewallSet, enable); err == nil {
		t.Fatal("no error")
	}
	f.failOn = ""
	st, _ := act(t, e, proto.ActFirewallStatus, struct{}{})
	if st.Config.Enabled || st.Deadline != 0 {
		t.Errorf("status: %+v", st)
	}
}

func TestFirewallUsesTheRealSSHPort(t *testing.T) {
	e, f := fwEnv(t)
	f.output = map[string]string{"sshd -T": "port 2222\naddressfamily any\n"}
	if _, err := act(t, e, proto.ActFirewallSet, enable); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(running(t, e), "tcp dport { 2222, 2087 } accept") {
		t.Errorf("rules:\n%s", running(t, e))
	}
}

func TestBlockAndUnblock(t *testing.T) {
	e, f := fwEnv(t)
	args := proto.FirewallBlockArgs{CIDR: "203.0.113.9", Reason: "guessing passwords", Minutes: 60, Protect: "198.51.100.1"}
	st, err := act(t, e, proto.ActFirewallBlock, args)
	if err != nil || len(st.Blocks) != 1 || st.Blocks[0].CIDR != "203.0.113.9/32" || st.Blocks[0].Expires == 0 {
		t.Fatalf("block: %+v %v", st, err)
	}
	// blocking works without the port filter, and survives a reboot
	boot, _ := os.ReadFile(e.Paths.FirewallFile)
	if !strings.Contains(string(boot), "203.0.113.9") || !strings.Contains(running(t, e), "policy accept") {
		t.Errorf("boot file: %s", boot)
	}
	if _, err := act(t, e, proto.ActFirewallBlock, proto.FirewallBlockArgs{CIDR: "198.51.100.1", Protect: "198.51.100.1"}); err == nil {
		t.Error("blocked the administrator")
	}
	mustWrite(t, filepath.Join(e.Paths.Root, "usr/bin/fail2ban-client"), "")
	mustWrite(t, filepath.Join(e.Paths.Root, "usr/bin/cscli"), "")
	st, err = act(t, e, proto.ActFirewallUnblock, proto.FirewallUnblockArgs{CIDR: "203.0.113.9/32"})
	if err != nil || len(st.Blocks) != 0 {
		t.Fatalf("unblock: %+v %v", st, err)
	}
	if f.called("fail2ban-client unban 203.0.113.9") != 1 || f.called("cscli decisions delete --ip 203.0.113.9") != 1 {
		t.Errorf("still banned elsewhere: %v", f.calls)
	}
	if _, statErr := os.Stat(e.Paths.FirewallFile); !os.IsNotExist(statErr) {
		t.Error("nothing to load at boot any more")
	}
}

func TestFirewallIsForAdministrators(t *testing.T) {
	e, _ := fwEnv(t)
	b, _ := json.Marshal(enable)
	r := Dispatch(context.Background(), e, Registry(), &proto.Request{Action: proto.ActFirewallSet, Args: b, Actor: proto.Actor{Role: "reseller"}})
	if r.OK || r.Error.Code != proto.CodeForbidden {
		t.Errorf("%+v", r)
	}
}
