package fwspec

import (
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestFail2banSettings(t *testing.T) {
	good := proto.Fail2banSettings{BanMinutes: 60, FindMinutes: 10, MaxRetry: 5, Ignore: []string{"198.51.100.7", "2001:db8::/48"}}
	if err := ValidateFail2ban(good); err != nil {
		t.Fatal(err)
	}
	for _, s := range []proto.Fail2banSettings{
		{BanMinutes: 0, FindMinutes: 10, MaxRetry: 5},
		{BanMinutes: 60, FindMinutes: 0, MaxRetry: 5},
		{BanMinutes: 60, FindMinutes: 10, MaxRetry: 1},
		{BanMinutes: 60, FindMinutes: 10, MaxRetry: 5, Ignore: []string{"1.2.3.4\nenabled = false"}},
	} {
		if ValidateFail2ban(s) == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	out := Fail2banJail(good, []string{"sshd", "hostrix-panel"}, "2087,2083")
	for _, want := range []string{"bantime = 60m", "findtime = 10m", "maxretry = 5", "ignoreip = 127.0.0.1/8 ::1 198.51.100.7/32 2001:db8::/48",
		"[sshd]\nenabled = true", "[hostrix-panel]\nenabled = true\nfilter = hostrix-panel\nport = 2087,2083"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[dovecot]") {
		t.Error("jail for a service that is not there")
	}
}

func TestWAFSettings(t *testing.T) {
	good := proto.WAFSettings{Mode: "block", DisabledRules: []int{920350, 920350}}
	if err := ValidateWAF(good); err != nil {
		t.Fatal(err)
	}
	for _, s := range []proto.WAFSettings{
		{Mode: "on"},
		{Mode: "block", DisabledRules: []int{0}},
		{Mode: "block", DisabledRules: []int{100001}}, // Hostrix's own rules
	} {
		if ValidateWAF(s) == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	out := WAFConfig(good)
	engine := strings.Index(out, "SecRuleEngine On")
	crs := strings.Index(out, "/usr/share/modsecurity-crs/rules/*.conf")
	remove := strings.Index(out, "SecRuleRemoveById 920350")
	if engine < 0 || !(engine < crs && crs < remove) {
		t.Errorf("order wrong:\n%s", out)
	}
	if !strings.Contains(WAFConfig(proto.WAFSettings{Mode: "detect"}), "SecRuleEngine DetectionOnly") {
		t.Error("detect mode must not block")
	}
	// the Host header does not say which website nginx answers with ("GET http://other.test/ ..."),
	// so no rule may switch checking off because of it
	if strings.Contains(out, "REQUEST_HEADERS:Host \"@rx") {
		t.Error("a website must be excluded by nginx, not by a header the visitor sends:", out)
	}
	if strings.Contains(out, "SecAuditLogParts ABIJ") || !strings.Contains(out, "SecAuditLogParts AHZ") {
		t.Error("the log must not keep request bodies or headers with passwords and cookies")
	}
}
