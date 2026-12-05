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
	// These need the mail server features of this version (see MailStatusResult.Features).
	Forwarders []MailForward `json:"forwarders,omitempty"`
	Lists      []MailList    `json:"lists,omitempty"`
	Replies    []MailReply   `json:"replies,omitempty"`
	Spam       *MailSpam     `json:"spam,omitempty"`
}

// MailForward sends the mail of one address of the domain on to other addresses.
type MailForward struct {
	Local    string   `json:"local_part"`
	To       []string `json:"destinations"`
	KeepCopy bool     `json:"keep_copy"` // also store it in the mailbox of that name
}

// MailList is an address that delivers to all its members.
type MailList struct {
	Local      string   `json:"local_part"`
	Members    []string `json:"members"`
	Restricted bool     `json:"restricted"` // only people signed in to this mail server may write to it
}

// Kinds of automatic reply. A vacation message replaces the autoresponder between its dates.
const (
	ReplyAuto     = "autoresponder"
	ReplyVacation = "vacation"
)

type MailReply struct {
	Local        string `json:"local_part"`
	Kind         string `json:"kind"`
	Subject      string `json:"subject"`
	Body         string `json:"body"`
	Starts       string `json:"starts,omitempty"` // YYYY-MM-DD, both days included
	Ends         string `json:"ends,omitempty"`
	IntervalDays int    `json:"interval_days"` // one reply per sender in this time
}

// MailSpam is what happens to unwanted mail of a domain's mailboxes.
type MailSpam struct {
	Action string   `json:"action"` // off|junk|delete
	Level  int      `json:"level"`  // spam score from which mail counts as spam; lower catches more
	Allow  []string `json:"allow"`  // addresses or @domains that are never spam
	Block  []string `json:"block"`  // addresses or @domains that always are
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
