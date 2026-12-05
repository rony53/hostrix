package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	mailDNSTag     = "mail"
	maxMailboxSize = 1 << 20 // MB
)

func mailKeyAAD(domainID int64) []byte { return []byte("mail.dkim:" + strconv.FormatInt(domainID, 10)) }

// mailEnabled reports whether the installer set up a mail server on this machine.
func (s *Server) mailEnabled(ctx context.Context) bool {
	return s.Store.GetSetting(ctx, "mail.enabled", "0") == "1"
}

func (rt *router) needMail(w http.ResponseWriter, r *http.Request) bool {
	if rt.s.mailEnabled(r.Context()) {
		return true
	}
	writeProblem(w, 409, "mail_unavailable", "Conflict", "no mail server is installed on this system", nil)
	return false
}

// syncMail publishes the account's mail domains and mailboxes. Mail is still delivered to a
// suspended account or mailbox, but nobody can sign in or send.
func (s *Server) syncMail(ctx context.Context, p *principal, o *store.User, purge ...proto.MailRef) error {
	if o.UID == nil || !s.mailEnabled(ctx) {
		return nil
	}
	domains, err := s.Store.ListMailDomains(ctx, o.ID)
	if err != nil {
		return err
	}
	boxes, err := s.Store.ListMailboxes(ctx, o.ID)
	if err != nil {
		return err
	}
	args := proto.MailSyncArgs{Owner: owner(o), Domains: []proto.MailDomain{}, Purge: purge}
	for _, d := range domains {
		key, err := s.Key.Open(d.KeyEnc, mailKeyAAD(d.DomainID))
		if err != nil {
			return fmt.Errorf("signing key of %s: %w", d.Name, err)
		}
		md := proto.MailDomain{Name: d.Name, Selector: d.Selector, Key: string(key), Mailboxes: []proto.Mailbox{}}
		for _, b := range boxes {
			if b.DomainID == d.DomainID {
				md.Mailboxes = append(md.Mailboxes, proto.Mailbox{Local: b.LocalPart, Hash: b.PasswordHash, QuotaMB: b.QuotaMB,
					Login: o.Status == "active" && b.Status == "active"})
			}
		}
		f, err := s.Store.GetMailFeatures(ctx, d.DomainID)
		if err != nil {
			return err
		}
		publishFeatures(&md, f, o.Status == "active")
		args.Domains = append(args.Domains, md)
	}
	return s.Agent.Call(ctx, proto.ActMailSync, p.actor(), args, nil)
}

// mailRecords are the DNS records a mail domain needs. ip may be a placeholder when the zone is
// hosted elsewhere.
func mailRecords(domain, dkim, ip string) []store.DNSRecord {
	return []store.DNSRecord{
		{Name: "mail", Type: "A", Content: ip, TTL: 3600},
		{Name: "@", Type: "MX", Content: "10 mail." + domain + ".", TTL: 3600},
		{Name: "@", Type: "TXT", Content: "v=spf1 a mx ~all", TTL: 3600},
		{Name: mailspec.Selector + "._domainkey", Type: "TXT", Content: dkim, TTL: 3600},
		{Name: "_dmarc", Type: "TXT", Content: "v=DMARC1; p=none", TTL: 3600},
	}
}

// recordPresent reports whether the zone already answers for what r would publish, in which case
// the customer's own record is left alone.
func recordPresent(have []*store.DNSRecord, r store.DNSRecord) bool {
	for _, h := range have {
		if h.Name != r.Name {
			continue
		}
		switch {
		case r.Type == "A" && (h.Type == "A" || h.Type == "AAAA" || h.Type == "CNAME"):
			return true
		case r.Name == "@" && r.Type == "TXT":
			if h.Type == "TXT" && strings.Contains(h.Content, "v=spf1") {
				return true
			}
		case h.Type == r.Type:
			return true
		}
	}
	return false
}

// publishMailDNS adds the missing mail records to the domain's zone, if the panel hosts it.
func (s *Server) publishMailDNS(ctx context.Context, p *principal, d *store.Domain, o *store.User, dkim string) error {
	if !s.dnsEnabled(ctx) {
		return nil
	}
	z, err := s.Store.GetZoneByDomain(ctx, d.ID)
	if err != nil {
		return nil // DNS for this domain is hosted elsewhere
	}
	c, err := s.dnsConfig(ctx)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteRecordsByTag(ctx, z.ID, mailDNSTag); err != nil {
		return err
	}
	have, err := s.Store.ListRecords(ctx, z.ID)
	if err != nil {
		return err
	}
	for _, r := range mailRecords(d.Name, dkim, c.IP) {
		if recordPresent(have, r) {
			continue
		}
		// TXT is stored as plain text: the agent splits long values (DKIM) into DNS strings itself
		if r.Type != "TXT" {
			if r.Content, err = dnsspec.Content(r.Type, r.Content); err != nil {
				return err
			}
		}
		tag := mailDNSTag
		r.ZoneID, r.ManagedBy, r.SystemTag = z.ID, "system", &tag
		if _, err := s.Store.AddRecord(ctx, r); err != nil {
			return err
		}
	}
	return s.syncZone(ctx, p, z, o)
}

func (s *Server) removeMailDNS(ctx context.Context, p *principal, domainID int64, o *store.User) error {
	z, err := s.Store.GetZoneByDomain(ctx, domainID)
	if err != nil {
		return nil
	}
	if err := s.Store.DeleteRecordsByTag(ctx, z.ID, mailDNSTag); err != nil {
		return err
	}
	return s.syncZone(ctx, p, z, o)
}

// mailBlocksDelete reports whether the domain, or one removed together with it, receives mail.
func (s *Server) mailBlocksDelete(ctx context.Context, d *store.Domain) bool {
	if _, err := s.Store.GetMailDomain(ctx, d.ID); err == nil {
		return true
	}
	kids, _ := s.Store.ListChildren(ctx, d.ID)
	for _, k := range kids {
		if s.mailBlocksDelete(ctx, k) {
			return true
		}
	}
	return false
}

type mailDomainView struct {
	ID      int64             `json:"id"`
	Name    string            `json:"name"`
	Enabled bool              `json:"enabled"`
	DNSHere bool              `json:"dns_hosted_here"`
	Records []store.DNSRecord `json:"records,omitempty"`
}

func (rt *router) mailOverview(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	domains, err := s.Store.ListDomains(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	boxes, err := s.Store.ListMailboxes(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if !s.mailEnabled(ctx) { // an install from the panel may have finished since; a failure here only delays it
		_, _ = s.mailInstallStatus(ctx, p)
	}
	ip := s.Store.GetSetting(ctx, "dns.ip", "")
	if ip == "" {
		ip = "SERVER_IP"
	}
	views := []mailDomainView{}
	for _, d := range domains {
		if d.Type != "primary" && d.Type != "addon" {
			continue
		}
		v := mailDomainView{ID: d.ID, Name: d.Name}
		if _, err := s.Store.GetZoneByDomain(ctx, d.ID); err == nil && s.dnsEnabled(ctx) {
			v.DNSHere = true
		}
		if m, err := s.Store.GetMailDomain(ctx, d.ID); err == nil {
			v.Enabled, v.Records = true, mailRecords(d.Name, m.PublicRecord, ip)
		}
		views = append(views, v)
	}
	writeJSON(w, 200, map[string]any{"available": s.mailEnabled(ctx), "domains": views, "mailboxes": boxes,
		"webmail":    s.webmailView(r, p, o),
		"connection": map[string]any{"host": hostOnly(r), "imap_port": 993, "pop3_port": 995, "smtp_port": 587, "smtps_port": 465}})
}

func (rt *router) mailDomainOn(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil || !rt.needMail(w, r) {
		return
	}
	if (d.Type != "primary" && d.Type != "addon") || o.UID == nil {
		s.fail(w, r, fmt.Errorf("%w: e-mail can be turned on for primary and addon domains", validate.ErrInvalid), false)
		return
	}
	key, err := mailspec.GenerateDKIM()
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	public, err := mailspec.DKIMRecord(key)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	enc, err := s.Key.Seal(key, mailKeyAAD(d.ID))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.CreateMailDomain(ctx, store.MailDomain{DomainID: d.ID, Selector: mailspec.Selector, KeyEnc: enc, PublicRecord: public}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		_ = s.Store.DeleteMailDomain(ctx, d.ID)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	warnings := []string{}
	if err := s.publishMailDNS(ctx, p, d, o, public); err != nil {
		warnings = append(warnings, "DNS records were not published: "+err.Error())
	}
	s.auditLog(r, p, "mail.domain.enable", "domain", d.Name, "success", nil)
	writeJSON(w, 201, map[string]any{"warnings": warnings})
}

func (rt *router) mailDomainOff(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil || !rt.needMail(w, r) {
		return
	}
	m, err := s.Store.GetMailDomain(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	boxes, err := s.Store.ListMailboxes(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	for _, b := range boxes {
		if b.DomainID == d.ID {
			writeProblem(w, 409, "conflict", "Conflict", "delete the mailboxes of this domain first", nil)
			return
		}
	}
	features, err := s.Store.GetMailFeatures(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(features.Forwarders) > 0 || len(features.Lists) > 0 {
		writeProblem(w, 409, "conflict", "Conflict", "delete the forwarders and mailing lists of this domain first", nil)
		return
	}
	if err := s.Store.DeleteMailDomain(ctx, d.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		_ = s.Store.CreateMailDomain(ctx, *m)
		_ = s.Store.SaveMailFeatures(ctx, d.ID, features)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if err := s.removeMailDNS(ctx, p, d.ID, o); err != nil {
		s.Log.Warn("mail DNS records not removed", "domain", d.Name, "err", err)
	}
	s.auditLog(r, p, "mail.domain.disable", "domain", d.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) mailboxCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	var req struct {
		DomainID  int64  `json:"domain_id"`
		LocalPart string `json:"local_part"`
		Password  string `json:"password"`
		QuotaMB   int    `json:"quota_mb"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	d, err := s.Store.GetDomain(ctx, req.DomainID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	o, err := s.Store.GetUser(ctx, d.UserID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if !rt.can(w, r, p, auth.AccountView, o) || !rt.needMail(w, r) {
		return
	}
	if _, err := s.Store.GetMailDomain(ctx, d.ID); err != nil {
		writeProblem(w, 409, "conflict", "Conflict", "turn on e-mail for this domain first", nil)
		return
	}
	local := strings.ToLower(req.LocalPart)
	if err := mailspec.LocalPart(local); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.Password(req.Password); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.IntRange("quota_mb", int64(req.QuotaMB), 0, maxMailboxSize); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.MaxMailboxes > 0 {
			if n, _ := s.Store.CountRows(ctx, "mailboxes", o.ID); int64(n) >= pkg.MaxMailboxes {
				writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d mailboxes", pkg.MaxMailboxes), nil)
				return
			}
		}
	}
	features, err := s.Store.GetMailFeatures(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if slices.ContainsFunc(features.Lists, func(l proto.MailList) bool { return l.Local == local }) {
		writeProblem(w, 409, "conflict", "Conflict", "a mailing list uses this address", nil)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), 10)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	b, err := s.Store.CreateMailbox(ctx, store.Mailbox{UserID: o.ID, DomainID: d.ID, LocalPart: local, PasswordHash: string(hash), QuotaMB: req.QuotaMB})
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		_ = s.Store.DeleteMailbox(ctx, b.ID)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "mail.mailbox.create", "mailbox", b.Address, "success", nil)
	writeJSON(w, 201, map[string]any{"mailbox": b})
}

func (rt *router) loadMailbox(w http.ResponseWriter, r *http.Request, p *principal) (*store.Mailbox, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	b, err := rt.s.Store.GetMailbox(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), b.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, o) || !rt.needMail(w, r) {
		return nil, nil
	}
	return b, o
}

func (rt *router) mailboxPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	b, o := rt.loadMailbox(w, r, p)
	if b == nil {
		return
	}
	var req struct {
		Password *string `json:"password"`
		QuotaMB  *int    `json:"quota_mb"`
		Status   *string `json:"status"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	old := *b
	if req.Password != nil {
		if err := validate.Password(*req.Password); err != nil {
			s.fail(w, r, err, false)
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(*req.Password), 10)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		b.PasswordHash = string(h)
	}
	if req.QuotaMB != nil {
		if err := validate.IntRange("quota_mb", int64(*req.QuotaMB), 0, maxMailboxSize); err != nil {
			s.fail(w, r, err, false)
			return
		}
		b.QuotaMB = *req.QuotaMB
	}
	if req.Status != nil {
		if *req.Status != "active" && *req.Status != "suspended" {
			s.fail(w, r, fmt.Errorf("%w: status must be active or suspended", validate.ErrInvalid), false)
			return
		}
		b.Status = *req.Status
	}
	if err := s.Store.SaveMailbox(ctx, b); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		_ = s.Store.SaveMailbox(ctx, &old)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "mail.mailbox.update", "mailbox", b.Address, "success", nil)
	writeJSON(w, 200, map[string]any{"mailbox": b})
}

func (rt *router) mailboxDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	b, o := rt.loadMailbox(w, r, p)
	if b == nil {
		return
	}
	if err := s.Store.DeleteMailbox(ctx, b.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncMail(ctx, p, o, proto.MailRef{Domain: strings.TrimPrefix(b.Address, b.LocalPart+"@"), Local: b.LocalPart}); err != nil {
		_, _ = s.Store.CreateMailbox(ctx, *b)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	// its automatic replies go too, unless the address is still forwarded: a new mailbox of the same
	// name must not start answering with somebody's old message
	if f, err := s.Store.GetMailFeatures(ctx, b.DomainID); err == nil &&
		!slices.ContainsFunc(f.Forwarders, func(w proto.MailForward) bool { return w.Local == b.LocalPart }) {
		n := len(f.Replies)
		f.Replies = slices.DeleteFunc(f.Replies, func(v proto.MailReply) bool { return v.Local == b.LocalPart })
		if len(f.Replies) != n {
			if err := s.Store.SaveMailFeatures(ctx, b.DomainID, f); err != nil {
				s.Log.Warn("automatic replies of a deleted mailbox not removed", "mailbox", b.Address, "err", err)
			}
		}
	}
	s.auditLog(r, p, "mail.mailbox.delete", "mailbox", b.Address, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}
