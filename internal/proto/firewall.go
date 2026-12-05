package proto

// The server firewall. The agent owns its state (root only), so a change that is undone because
// nobody confirmed it cannot leave the panel and the server disagreeing.
const (
	ActFirewallStatus  = "firewall.status"
	ActFirewallSet     = "firewall.set"
	ActFirewallConfirm = "firewall.confirm"
	ActFirewallRevert  = "firewall.revert"
	ActFirewallBlock   = "firewall.block"
	ActFirewallUnblock = "firewall.unblock"
)

// FirewallRule opens or closes a port, or a port range, for everybody or for one network.
type FirewallRule struct {
	Action   string `json:"action"`   // allow|deny
	Protocol string `json:"protocol"` // tcp|udp
	PortFrom int    `json:"port_from"`
	PortTo   int    `json:"port_to"`          // equal to PortFrom for a single port
	Source   string `json:"source,omitempty"` // IP or CIDR; empty = anyone
	Comment  string `json:"comment,omitempty"`
}

// FirewallConfig is what an administrator edits.
type FirewallConfig struct {
	Enabled        bool           `json:"enabled"`
	ClosedServices []string       `json:"closed_services"` // standard services that are not opened
	Rules          []FirewallRule `json:"rules"`
}

// IPBlock drops everything from an address or network. Expires is a unix time, 0 = permanent.
type IPBlock struct {
	CIDR    string `json:"cidr"`
	Reason  string `json:"reason,omitempty"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires,omitempty"`
}

// FirewallService is a standard service of the server with the ports it needs.
type FirewallService struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Ports  string `json:"ports"`
	Open   bool   `json:"open"`
	Locked bool   `json:"locked"` // can never be closed: closing it would shut the administrator out
}

// FirewallStatus describes the firewall. While a change waits for confirmation, Config is the new
// one and Deadline says when it will be undone.
type FirewallStatus struct {
	Available bool              `json:"available"` // nftables is installed
	Conflict  string            `json:"conflict,omitempty"`
	Config    FirewallConfig    `json:"config"`
	Services  []FirewallService `json:"services"`
	Blocks    []IPBlock         `json:"blocks"`
	Deadline  int64             `json:"deadline,omitempty"`
}

type FirewallSetArgs struct {
	Config FirewallConfig `json:"config"`
}

type FirewallBlockArgs struct {
	CIDR    string `json:"cidr"`
	Reason  string `json:"reason,omitempty"`
	Minutes int    `json:"minutes,omitempty"` // 0 = permanent
	Protect string `json:"protect,omitempty"` // the administrator's own address, never to be blocked
}

type FirewallUnblockArgs struct {
	CIDR string `json:"cidr"`
}
