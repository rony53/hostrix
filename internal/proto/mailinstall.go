package proto

// Adding the mail server from the panel (Ubuntu 24.04).
const (
	ActMailStatus  = "mail.status"
	ActMailInstall = "mail.install"
	ActMailUpgrade = "mail.upgrade" // add this version's features to an installed mail server
)

type MailInstallArgs struct {
	Host string `json:"host"` // the mail server's own name, e.g. mail.example.com
}

type MailStatusResult struct {
	Supported bool   `json:"supported"`
	State     string `json:"state"` // "" | queued | installing | failed | done
	Message   string `json:"message,omitempty"`
	// Features: the mail server can do forwarders, automatic replies, spam filters and lists.
	Features       bool   `json:"features"`
	UpgradeState   string `json:"upgrade_state"`
	UpgradeMessage string `json:"upgrade_message,omitempty"`
}
