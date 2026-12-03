package proto

// Roundcube webmail (Ubuntu 24.04).
const (
	ActWebmailLogin   = "webmail.login"
	ActWebmailStatus  = "webmail.status"
	ActWebmailInstall = "webmail.install"
)

type WebmailStatusResult struct {
	Supported bool   `json:"supported"`
	State     string `json:"state"` // "" | queued | installing | failed | done
	Message   string `json:"message,omitempty"`
}

type WebmailLoginArgs struct {
	Owner   Owner  `json:"owner"`
	Address string `json:"address"` // one of the owner's mailboxes
}

type WebmailLoginResult struct {
	Token     string `json:"token"` // single use; POSTed by the browser to webmail
	ExpiresIn int    `json:"expires_in"`
}
