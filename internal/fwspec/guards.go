package fwspec

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxList = 100

// DefaultFail2ban are the settings of a new installation.
func DefaultFail2ban() proto.Fail2banSettings {
	return proto.Fail2banSettings{BanMinutes: 60, FindMinutes: 10, MaxRetry: 5, Ignore: []string{}}
}

// DefaultWAF only records: an administrator looks at what it would refuse before it refuses.
func DefaultWAF() proto.WAFSettings {
	return proto.WAFSettings{Mode: "detect", ExcludedHosts: []string{}, DisabledRules: []int{}}
}

func ValidateFail2ban(s proto.Fail2banSettings) error {
	if s.BanMinutes < 1 || s.BanMinutes > 525600 {
		return invalid("ban time must be between 1 minute and a year")
	}
	if s.FindMinutes < 1 || s.FindMinutes > 1440 {
		return invalid("counting time must be between 1 minute and a day")
	}
	if s.MaxRetry < 2 || s.MaxRetry > 100 {
		return invalid("allowed failures must be between 2 and 100")
	}
	if len(s.Ignore) > maxList {
		return invalid("at most %d trusted addresses", maxList)
	}
	for _, a := range s.Ignore {
		if _, err := network(a); err != nil {
			return err
		}
	}
	return nil
}

// Fail2banPanelFilter matches the line the panel writes for a refused sign-in. The line holds
// nothing the visitor chose but their address.
const Fail2banPanelFilter = `# Managed by Hostrix
[Definition]
failregex = "msg":"panel sign-in failed","ip":"<ADDR>"
journalmatch = _SYSTEMD_UNIT=hostrix-api.service
datepattern = {NONE}
`

// Fail2banJail writes the jail file for the services present on the server. Names come from the
// caller, not from a request; the settings must have been validated.
func Fail2banJail(s proto.Fail2banSettings, jails []string, panelPorts string) string {
	ignore := []string{"127.0.0.1/8", "::1"}
	for _, a := range s.Ignore {
		if n, err := network(a); err == nil {
			ignore = append(ignore, n.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by Hostrix: changes made here are overwritten.\n[DEFAULT]\nbantime = %dm\nfindtime = %dm\nmaxretry = %d\nignoreip = %s\nbanaction = nftables-multiport\nbanaction_allports = nftables-allports\nbackend = systemd\n",
		s.BanMinutes, s.FindMinutes, s.MaxRetry, strings.Join(ignore, " "))
	for _, j := range jails {
		fmt.Fprintf(&b, "\n[%s]\nenabled = true\n", j)
		switch j {
		case "hostrix-panel":
			fmt.Fprintf(&b, "filter = hostrix-panel\nport = %s\n", panelPorts)
		case "postfix-sasl": // on Ubuntu the postfix.service unit is only a wrapper
			b.WriteString("journalmatch = _SYSTEMD_UNIT=postfix@-.service + _SYSTEMD_UNIT=postfix.service\n")
		}
	}
	return b.String()
}

var reHost = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$`)

// Rule ids below 200000 are Hostrix's and the base configuration's own; the OWASP rules use 9xxxxx.
const minRuleID = 200000

func ValidateWAF(s proto.WAFSettings) error {
	if s.Mode != "off" && s.Mode != "detect" && s.Mode != "block" {
		return invalid("mode must be off, detect or block")
	}
	if len(s.ExcludedHosts) > maxList || len(s.DisabledRules) > maxList {
		return invalid("at most %d exceptions of each kind", maxList)
	}
	for _, h := range s.ExcludedHosts {
		if len(h) > 253 || !reHost.MatchString(h) {
			return fmt.Errorf("%w: %q is not a domain name", validate.ErrInvalid, h)
		}
	}
	for _, id := range s.DisabledRules {
		if id < minRuleID || id > 999999 {
			return invalid("rule numbers are between %d and 999999", minRuleID)
		}
	}
	return nil
}

// WAFConfig writes the ModSecurity configuration. The audit log keeps no request headers or
// bodies, which carry cookies and passwords; the site's name is recorded by a rule of its own.
func WAFConfig(s proto.WAFSettings) string {
	engine := "DetectionOnly"
	if s.Mode == "block" {
		engine = "On"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# Managed by Hostrix: changes made here are overwritten.
Include /etc/nginx/modsecurity.conf
SecRuleEngine %s
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine RelevantOnly
SecAuditLogParts AHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog %s
# phpMyAdmin and webmail carry SQL and mail text, which look like attacks
SecRule SERVER_PORT "@rx ^(?:2095|2096)$" "id:100001,phase:1,pass,nolog,ctl:ruleEngine=Off"
`, engine, WAFAuditLog)
	if len(s.ExcludedHosts) > 0 {
		hosts := make([]string, len(s.ExcludedHosts))
		for i, h := range s.ExcludedHosts {
			hosts[i] = regexp.QuoteMeta(h)
		}
		fmt.Fprintf(&b, `SecRule REQUEST_HEADERS:Host "@rx ^(?i:%s)(?::[0-9]+)?$" "id:100003,phase:1,pass,nolog,ctl:ruleEngine=Off"`+"\n", strings.Join(hosts, "|"))
	}
	b.WriteString(`Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
SecRule TX:ANOMALY_SCORE "@gt 0" "id:100002,phase:5,pass,log,msg:'hostrix-site',logdata:'%{REQUEST_HEADERS.Host}'"
`)
	if len(s.DisabledRules) > 0 {
		ids := slices.Clone(s.DisabledRules)
		slices.Sort(ids)
		text := make([]string, len(ids))
		for i, id := range ids {
			text[i] = strconv.Itoa(id)
		}
		fmt.Fprintf(&b, "SecRuleRemoveById %s\n", strings.Join(slices.Compact(text), " "))
	}
	return b.String()
}

// Where ModSecurity's files live.
const (
	WAFConfigFile = "/etc/nginx/hostrix-waf/main.conf"
	WAFEnableFile = "/etc/nginx/conf.d/10-hostrix-waf.conf"
	WAFAuditLog   = "/var/log/hostrix-waf/audit.log"
	WAFEnable     = "# Managed by Hostrix\nmodsecurity on;\nmodsecurity_rules_file " + WAFConfigFile + ";\n"
)
