package proto

// Adding the mail server from the panel (Ubuntu 24.04).
const (
	ActMailStatus  = "mail.status"
	ActMailInstall = "mail.install"
)

type MailInstallArgs struct {
	Host string `json:"host"` // the mail server's own name, e.g. mail.example.com
}

type MailStatusResult struct {
	Supported bool   `json:"supported"`
	State     string `json:"state"` // "" | queued | installing | failed | done
	Message   string `json:"message,omitempty"`
}
