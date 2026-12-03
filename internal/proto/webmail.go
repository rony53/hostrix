package proto

// Roundcube webmail (Ubuntu 24.04).
const ActWebmailLogin = "webmail.login"

type WebmailLoginArgs struct {
	Owner   Owner  `json:"owner"`
	Address string `json:"address"` // one of the owner's mailboxes
}

type WebmailLoginResult struct {
	Token     string `json:"token"` // single use; POSTed by the browser to webmail
	ExpiresIn int    `json:"expires_in"`
}
