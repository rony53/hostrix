package proto

// The intrusion guards: Fail2ban (password guessing), CrowdSec (known bad addresses and web
// scanners) and ModSecurity (attacks on websites).
const (
	ActGuardStatus  = "guard.status"
	ActGuardInstall = "guard.install"
	ActGuardControl = "guard.control"
	ActFail2banSet  = "guard.fail2ban.set"
	ActWAFSet       = "guard.waf.set"
	ActWAFState     = "guard.waf.state"
)

// Guard tools.
const (
	ToolFail2ban    = "fail2ban"
	ToolCrowdSec    = "crowdsec"
	ToolModSecurity = "modsecurity"
)

type GuardInstallArgs struct {
	Tool string `json:"tool"`
}

type GuardControlArgs struct {
	Tool string `json:"tool"` // fail2ban|crowdsec
	On   bool   `json:"on"`
}

type Fail2banSettings struct {
	BanMinutes  int      `json:"ban_minutes"`
	FindMinutes int      `json:"find_minutes"` // failures are counted within this time
	MaxRetry    int      `json:"max_retry"`
	Ignore      []string `json:"ignore"` // addresses that are never banned
}

// WAFState is what anybody managing a website may know about the web firewall.
type WAFState struct {
	Installed bool   `json:"installed"`
	Mode      string `json:"mode"` // off|detect|block
}

type WAFSettings struct {
	Mode          string `json:"mode"` // off|detect|block
	DisabledRules []int  `json:"disabled_rules"`
}

// GuardTool is what is known about each guard. State is the progress of an installation.
type GuardTool struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	State     string `json:"state"` // ""|queued|installing|failed|done
	Message   string `json:"message,omitempty"`
}

type Fail2banJail struct {
	Name   string   `json:"name"`
	Failed int      `json:"failed"`
	Banned []string `json:"banned"`
}

type Fail2banStatus struct {
	GuardTool
	Settings Fail2banSettings `json:"settings"`
	Jails    []Fail2banJail   `json:"jails"`
}

type CrowdSecDecision struct {
	Value    string `json:"value"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"`
}

type CrowdSecStatus struct {
	GuardTool
	Decisions []CrowdSecDecision `json:"decisions"`
}

type WAFEvent struct {
	Time    string `json:"time"`
	IP      string `json:"ip"`
	Host    string `json:"host"`
	URI     string `json:"uri"`
	RuleID  int    `json:"rule_id"`
	Message string `json:"message"`
	Blocked bool   `json:"blocked"`
}

type WAFStatus struct {
	GuardTool
	Settings WAFSettings `json:"settings"`
	Events   []WAFEvent  `json:"events"`
}

type GuardStatus struct {
	Supported bool           `json:"supported"`
	Fail2ban  Fail2banStatus `json:"fail2ban"`
	CrowdSec  CrowdSecStatus `json:"crowdsec"`
	WAF       WAFStatus      `json:"waf"`
}
