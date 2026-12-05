package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func guardEnv(t *testing.T) (*Env, *fakeRunner) {
	e, f := fwEnv(t)
	root := e.Paths.Root
	e.Paths.GuardDir = filepath.Join(root, "var/lib/hostrix-guard")
	e.Plat.ID, e.Plat.VersionID, e.Plat.Family = "ubuntu", "24.04", "debian"
	return e, f
}

func guard(t *testing.T, e *Env, action string, args any) (proto.GuardStatus, *proto.Error) {
	t.Helper()
	b, _ := json.Marshal(args)
	r := Dispatch(context.Background(), e, Registry(), &proto.Request{Action: action, Args: b, Actor: proto.Actor{Role: "admin"}})
	var st proto.GuardStatus
	if r.OK {
		_ = json.Unmarshal(r.Result, &st)
	}
	return st, r.Error
}

func guardFile(e *Env, path string) string { return filepath.Join(e.Paths.Root, path) }

func TestGuardInstallRunsInItsOwnUnit(t *testing.T) {
	e, f := guardEnv(t)
	if _, err := guard(t, e, proto.ActGuardInstall, proto.GuardInstallArgs{Tool: "apache"}); err == nil {
		t.Error("unknown tool accepted")
	}
	st, err := guard(t, e, proto.ActGuardInstall, proto.GuardInstallArgs{Tool: "fail2ban"})
	if err != nil || st.Fail2ban.State != "queued" {
		t.Fatalf("%+v %v", st.Fail2ban, err)
	}
	if f.called("systemd-run --unit=hostrix-guard-fail2ban --collect") != 1 {
		t.Errorf("calls: %v", f.calls)
	}
	if _, err := guard(t, e, proto.ActGuardInstall, proto.GuardInstallArgs{Tool: "fail2ban"}); err == nil || err.Code != proto.CodeConflict {
		t.Errorf("second install: %v", err)
	}
	e.Plat.ID = "almalinux"
	if _, err := guard(t, e, proto.ActGuardInstall, proto.GuardInstallArgs{Tool: "crowdsec"}); err == nil {
		t.Error("unsupported system accepted")
	}
}

func TestGuardStatusReadsTheTools(t *testing.T) {
	e, f := guardEnv(t)
	mustWrite(t, guardFile(e, "usr/bin/fail2ban-client"), "")
	mustWrite(t, guardFile(e, "usr/bin/cscli"), "")
	mustWrite(t, guardFile(e, "usr/lib/nginx/modules/ngx_http_modsecurity_module.so"), "")
	mustWrite(t, guardFile(e, "var/log/hostrix-waf/audit.log"), `half a line
{"transaction":{"client_ip":"203.0.113.4","time_stamp":"Sat Dec  5 06:30:34 2026","request":{"uri":"/p?q=1"},"response":{"http_code":403},"producer":{"secrules_engine":"Enabled"},"messages":[{"message":"XSS","details":{"ruleId":"941100","data":""}},{"message":"Inbound Anomaly Score Exceeded","details":{"ruleId":"949110","data":""}},{"message":"hostrix-site","details":{"ruleId":"100002","data":"shop.example"}}]}}
`)
	f.output = map[string]string{
		"systemctl is-active fail2ban.service": "active\n",
		"fail2ban-client status":               "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n",
		"fail2ban-client status sshd":          "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t2\n`- Actions\n   `- Banned IP list:\t203.0.113.1 203.0.113.2\n",
		"systemctl is-active crowdsec.service": "active\n",
		"cscli decisions list -o json":         `[{"decisions":[{"value":"203.0.113.3","scenario":"crowdsecurity/ssh-bf","duration":"3h59m","type":"ban"}]}]`,
	}
	st, err := guard(t, e, proto.ActGuardStatus, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Fail2ban.Running || len(st.Fail2ban.Jails) != 1 || st.Fail2ban.Jails[0].Failed != 2 || len(st.Fail2ban.Jails[0].Banned) != 2 {
		t.Errorf("fail2ban: %+v", st.Fail2ban)
	}
	if !st.CrowdSec.Installed || len(st.CrowdSec.Decisions) != 1 || st.CrowdSec.Decisions[0].Value != "203.0.113.3" {
		t.Errorf("crowdsec: %+v", st.CrowdSec)
	}
	w := st.WAF
	if !w.Installed || w.Settings.Mode != "off" || len(w.Events) != 1 {
		t.Fatalf("waf: %+v", w)
	}
	if ev := w.Events[0]; ev.RuleID != 941100 || ev.Host != "shop.example" || !ev.Blocked || ev.IP != "203.0.113.4" {
		t.Errorf("event: %+v", ev)
	}
}

func TestWAFModeIsRolledBackWhenNginxRefuses(t *testing.T) {
	e, f := guardEnv(t)
	for _, p := range []string{"etc/nginx/hostrix-waf", "etc/nginx/conf.d"} {
		if err := os.MkdirAll(guardFile(e, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	set := proto.WAFSettings{Mode: "block"}
	if _, err := guard(t, e, proto.ActWAFSet, set); err == nil {
		t.Fatal("accepted without ModSecurity")
	}
	mustWrite(t, guardFile(e, "usr/lib/nginx/modules/ngx_http_modsecurity_module.so"), "")
	f.failOn = "nginx -t"
	if _, err := guard(t, e, proto.ActWAFSet, set); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(guardFile(e, "etc/nginx/conf.d/10-hostrix-waf.conf")); !os.IsNotExist(err) {
		t.Error("the broken configuration stayed")
	}
	f.failOn = ""
	st, err := guard(t, e, proto.ActWAFSet, set)
	if err != nil || st.WAF.Settings.Mode != "block" {
		t.Fatalf("%+v %v", st.WAF, err)
	}
	b, _ := os.ReadFile(guardFile(e, "etc/nginx/hostrix-waf/main.conf"))
	if !strings.Contains(string(b), "SecRuleEngine On") || f.called("systemctl reload nginx.service") != 1 {
		t.Errorf("not applied: %v", f.calls)
	}
	if _, err := guard(t, e, proto.ActWAFSet, proto.WAFSettings{Mode: "off"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(guardFile(e, "etc/nginx/conf.d/10-hostrix-waf.conf")); !os.IsNotExist(err) {
		t.Error("still switched on")
	}
}

func TestGuardsCanBeSwitchedOffAndOn(t *testing.T) {
	e, f := guardEnv(t)
	if _, err := guard(t, e, proto.ActGuardControl, proto.GuardControlArgs{Tool: "crowdsec"}); err == nil {
		t.Error("not installed, but switched")
	}
	mustWrite(t, guardFile(e, "usr/bin/cscli"), "")
	if _, err := guard(t, e, proto.ActGuardControl, proto.GuardControlArgs{Tool: "crowdsec", On: false}); err != nil {
		t.Fatal(err)
	}
	if f.called("systemctl disable --now crowdsec-firewall-bouncer.service crowdsec.service") != 1 {
		t.Errorf("calls: %v", f.calls)
	}
}

func TestFail2banSettingsAreWritten(t *testing.T) {
	e, f := guardEnv(t)
	mustWrite(t, guardFile(e, "usr/bin/fail2ban-client"), "")
	mustWrite(t, guardFile(e, "etc/fail2ban/jail.d/zz-hostrix.local"), "old")
	mustWrite(t, guardFile(e, "etc/fail2ban/filter.d/x"), "")
	s := proto.Fail2banSettings{BanMinutes: 120, FindMinutes: 10, MaxRetry: 4}
	f.failOn = "fail2ban-client -t"
	if _, err := guard(t, e, proto.ActFail2banSet, s); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(guardFile(e, "etc/fail2ban/jail.d/zz-hostrix.local")); string(b) != "old" {
		t.Errorf("not restored: %s", b)
	}
	f.failOn = ""
	st, err := guard(t, e, proto.ActFail2banSet, s)
	if err != nil || st.Fail2ban.Settings.BanMinutes != 120 {
		t.Fatalf("%+v %v", st.Fail2ban, err)
	}
	b, _ := os.ReadFile(guardFile(e, "etc/fail2ban/jail.d/zz-hostrix.local"))
	if !strings.Contains(string(b), "bantime = 120m") || !strings.Contains(string(b), "port = 2087,2083") {
		t.Errorf("jail file:\n%s", b)
	}
}

// the installer switches ModSecurity to watching before any administrator has saved settings
func TestFreshWAFInstallShowsAsWatching(t *testing.T) {
	e, _ := guardEnv(t)
	mustWrite(t, guardFile(e, "usr/lib/nginx/modules/ngx_http_modsecurity_module.so"), "")
	mustWrite(t, guardFile(e, "etc/nginx/conf.d/10-hostrix-waf.conf"), "modsecurity on;")
	st, err := guard(t, e, proto.ActGuardStatus, struct{}{})
	if err != nil || st.WAF.Settings.Mode != "detect" {
		t.Fatalf("%+v %v", st.WAF.Settings, err)
	}
}

// Customers decide per website, so they may learn whether there is a web firewall, and no more.
func TestCustomersCanAskForTheWebFirewallMode(t *testing.T) {
	e, _ := guardEnv(t)
	ask := func() proto.WAFState {
		r := Dispatch(context.Background(), e, Registry(), &proto.Request{Action: proto.ActWAFState, Args: raw(t, struct{}{}), Actor: proto.Actor{Role: "user", Username: "alice"}})
		if !r.OK {
			t.Fatalf("%+v", r.Error)
		}
		var st proto.WAFState
		_ = json.Unmarshal(r.Result, &st)
		return st
	}
	if st := ask(); st.Installed {
		t.Errorf("%+v", st)
	}
	mustWrite(t, guardFile(e, "usr/lib/nginx/modules/ngx_http_modsecurity_module.so"), "")
	mustWrite(t, guardFile(e, "etc/nginx/conf.d/10-hostrix-waf.conf"), "modsecurity on;")
	if st := ask(); !st.Installed || st.Mode != "detect" {
		t.Errorf("%+v", st)
	}
}

// An update replaces only the programs: a configuration an older version wrote (with its list of
// websites not checked, which a visitor could abuse) must be rewritten when the agent starts.
func TestWAFConfigIsRewrittenAfterAnUpdate(t *testing.T) {
	e, f := guardEnv(t)
	conf := guardFile(e, "etc/nginx/hostrix-waf/main.conf")
	refresh := func() {
		t.Helper()
		if err := RefreshWAF(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	refresh() // no web firewall: nothing happens
	if len(f.calls) != 0 {
		t.Fatalf("calls: %v", f.calls)
	}
	mustWrite(t, guardFile(e, "usr/lib/nginx/modules/ngx_http_modsecurity_module.so"), "")
	mustWrite(t, guardFile(e, "etc/nginx/conf.d/10-hostrix-waf.conf"), "modsecurity on;")
	mustWrite(t, conf, "SecRule REQUEST_HEADERS:Host \"@rx ^a$\" \"id:100003\"\n")
	mustWrite(t, filepath.Join(e.Paths.GuardDir, "modsecurity.settings"), `{"mode":"block","excluded_hosts":["a.test"],"disabled_rules":[]}`)

	f.failOn = "nginx -t" // a refused configuration leaves the old one in place
	if err := RefreshWAF(context.Background(), e); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "id:100003") {
		t.Errorf("not rolled back:\n%s", b)
	}
	f.failOn = ""
	refresh()
	if b, _ := os.ReadFile(conf); strings.Contains(string(b), "id:100003") || !strings.Contains(string(b), "SecRuleEngine On") {
		t.Errorf("not rewritten:\n%s", b)
	}
	refresh() // already current: nginx is not reloaded again
	if n := f.called("systemctl reload nginx.service"); n != 1 {
		t.Errorf("reloaded %d times", n)
	}
}
