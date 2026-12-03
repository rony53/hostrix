package proto

// Phase 5: e-mail.
const ActMailSync = "mail.sync"

type Mailbox struct {
	Local   string `json:"local"`
	Hash    string `json:"hash"` // bcrypt
	QuotaMB int    `json:"quota_mb"`
	Login   bool   `json:"login"` // false: mail is still delivered, nobody can sign in or send
}

type MailDomain struct {
	Name      string    `json:"name"`
	Selector  string    `json:"selector"`
	Key       string    `json:"key"` // DKIM private key, PEM
	Mailboxes []Mailbox `json:"mailboxes"`
}

type MailRef struct {
	Domain string `json:"domain"`
	Local  string `json:"local"`
}

// MailSyncArgs replaces all mail domains and mailboxes of the owner. Stored mail is only
// deleted for the mailboxes listed in Purge.
type MailSyncArgs struct {
	Owner   Owner        `json:"owner"`
	Domains []MailDomain `json:"domains"`
	Purge   []MailRef    `json:"purge,omitempty"`
}
