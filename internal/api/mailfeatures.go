package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// Forwarders, automatic replies, spam filters and mailing lists. Each belongs to a mail domain;
// whoever manages the account may change them.

// mailReady reports whether the installed mail server can do these.
func (s *Server) mailReady(ctx context.Context, p *principal) bool {
	if !s.mailEnabled(ctx) {
		return false
	}
	var st proto.MailStatusResult
	return s.Agent.Call(ctx, proto.ActMailStatus, p.actor(), struct{}{}, &st) == nil && st.Features
}

// publishFeatures puts a domain's features into what is sent to the mail server. A suspended
// account answers nobody automatically, and a reply whose address is gone is left out.
func publishFeatures(md *proto.MailDomain, f store.MailFeatures, active bool) {
	md.Forwarders, md.Lists, md.Spam = f.Forwarders, f.Lists, f.Spam
	if !active {
		return
	}
	for _, r := range f.Replies {
		if slices.ContainsFunc(md.Mailboxes, func(b proto.Mailbox) bool { return b.Local == r.Local }) ||
			slices.ContainsFunc(f.Forwarders, func(w proto.MailForward) bool { return w.Local == r.Local }) {
			md.Replies = append(md.Replies, r)
		}
	}
}

type featureRow struct {
	DomainID int64  `json:"domain_id"`
	Domain   string `json:"domain"`
}

type forwarderView struct {
	featureRow
	proto.MailForward
}
type listView struct {
	featureRow
	proto.MailList
}
type replyView struct {
	featureRow
	proto.MailReply
}
type spamView struct {
	featureRow
	proto.MailSpam
}

type featureDomain struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Mailboxes []string `json:"mailboxes"`
}

func (rt *router) mailFeatureList(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	mds, err := s.Store.ListMailDomains(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	boxes, err := s.Store.ListMailboxes(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	domains, forwarders, lists, replies, spam := []featureDomain{}, []forwarderView{}, []listView{}, []replyView{}, []spamView{}
	for _, d := range mds {
		fd := featureDomain{ID: d.DomainID, Name: d.Name, Mailboxes: []string{}}
		for _, b := range boxes {
			if b.DomainID == d.DomainID {
				fd.Mailboxes = append(fd.Mailboxes, b.LocalPart)
			}
		}
		domains = append(domains, fd)
		f, err := s.Store.GetMailFeatures(ctx, d.DomainID)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		row := featureRow{d.DomainID, d.Name}
		for _, x := range f.Forwarders {
			forwarders = append(forwarders, forwarderView{row, x})
		}
		for _, x := range f.Lists {
			lists = append(lists, listView{row, x})
		}
		for _, x := range f.Replies {
			replies = append(replies, replyView{row, x})
		}
		if f.Spam != nil {
			spam = append(spam, spamView{row, *f.Spam})
		}
	}
	writeJSON(w, 200, map[string]any{"available": s.mailEnabled(ctx), "ready": s.mailReady(ctx, p),
		"domains": domains, "forwarders": forwarders, "lists": lists, "replies": replies, "spam": spam})
}

// featureLock lets one change to an account's mail settings run at a time.
func (s *Server) featureLock(userID int64) (unlock func()) {
	m, _ := s.features.LoadOrStore(userID, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// changeFeatures applies one change to a domain's features: check, save, publish, and put back
// what was there if the mail server refuses.
func (rt *router) changeFeatures(w http.ResponseWriter, r *http.Request, p *principal, action, subject string,
	change func(ctx context.Context, d *store.Domain, o *store.User, f *store.MailFeatures) error) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil || !rt.needMail(w, r) {
		return
	}
	if _, err := s.Store.GetMailDomain(ctx, d.ID); err != nil {
		writeProblem(w, 409, "conflict", "Conflict", "turn on e-mail for this domain first", nil)
		return
	}
	if !s.mailReady(ctx, p) {
		writeProblem(w, 409, "mail_outdated", "Conflict", "the mail server must be updated first; an administrator can do it on the E-mail page", nil)
		return
	}
	defer s.featureLock(o.ID)()
	old, err := s.Store.GetMailFeatures(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	next, err := s.Store.GetMailFeatures(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := change(ctx, d, o, &next); err != nil {
		s.fail(w, r, err, false)
		return
	}
	boxes, err := s.Store.ListMailboxes(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	check := proto.MailDomain{Name: d.Name, Forwarders: next.Forwarders, Lists: next.Lists, Replies: next.Replies, Spam: next.Spam}
	for _, b := range boxes {
		if b.DomainID == d.ID {
			check.Mailboxes = append(check.Mailboxes, proto.Mailbox{Local: b.LocalPart})
		}
	}
	if err := mailspec.ValidateFeatures(&check); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SaveMailFeatures(ctx, d.ID, next); err != nil {
		s.fail(w, r, err, false)
		return
	}
	target := subject + "@" + d.Name
	if subject == "" {
		target = d.Name
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		_ = s.Store.SaveMailFeatures(ctx, d.ID, old)
		s.auditLog(r, p, action, "mail", target, "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, action, "mail", target, "success", nil)
	writeJSON(w, 200, map[string]any{})
}

func lowered(list []string) []string {
	out := []string{}
	for _, v := range list {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	return out
}

// othersList refuses a destination that is a members-only list of another account: expanding to it
// would get around the rule on who may write to it.
func (s *Server) othersList(ctx context.Context, o *store.User, destinations []string) error {
	for _, a := range destinations {
		local, domain, ok := strings.Cut(a, "@")
		if !ok {
			continue
		}
		d, err := s.Store.GetDomainByName(ctx, domain)
		if err != nil || d.UserID == o.ID {
			continue
		}
		f, err := s.Store.GetMailFeatures(ctx, d.ID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(f.Lists, func(l proto.MailList) bool { return l.Local == local && l.Restricted }) {
			return fmt.Errorf("%w: %s is a closed mailing list of another account", validate.ErrInvalid, a)
		}
	}
	return nil
}

func (rt *router) forwarderPut(w http.ResponseWriter, r *http.Request, p *principal) {
	local := strings.ToLower(r.PathValue("local"))
	var req struct {
		Destinations []string `json:"destinations"`
		KeepCopy     bool     `json:"keep_copy"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.changeFeatures(w, r, p, "mail.forwarder.save", local, func(ctx context.Context, _ *store.Domain, o *store.User, f *store.MailFeatures) error {
		x := proto.MailForward{Local: local, To: lowered(req.Destinations), KeepCopy: req.KeepCopy}
		f.Forwarders = append(slices.DeleteFunc(f.Forwarders, func(v proto.MailForward) bool { return v.Local == local }), x)
		return rt.s.othersList(ctx, o, x.To)
	})
}

func (rt *router) forwarderDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	local := strings.ToLower(r.PathValue("local"))
	rt.changeFeatures(w, r, p, "mail.forwarder.delete", local, func(ctx context.Context, d *store.Domain, o *store.User, f *store.MailFeatures) error {
		n := len(f.Forwarders)
		f.Forwarders = slices.DeleteFunc(f.Forwarders, func(v proto.MailForward) bool { return v.Local == local })
		if len(f.Forwarders) == n {
			return store.ErrNotFound
		}
		boxes, err := rt.s.Store.ListMailboxes(ctx, o.ID)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(boxes, func(b *store.Mailbox) bool { return b.DomainID == d.ID && b.LocalPart == local }) {
			f.Replies = slices.DeleteFunc(f.Replies, func(v proto.MailReply) bool { return v.Local == local })
		}
		return nil
	})
}

func (rt *router) listPut(w http.ResponseWriter, r *http.Request, p *principal) {
	local := strings.ToLower(r.PathValue("local"))
	var req struct {
		Members    []string `json:"members"`
		Restricted bool     `json:"restricted"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.changeFeatures(w, r, p, "mail.list.save", local, func(ctx context.Context, _ *store.Domain, o *store.User, f *store.MailFeatures) error {
		x := proto.MailList{Local: local, Members: lowered(req.Members), Restricted: req.Restricted}
		f.Lists = append(slices.DeleteFunc(f.Lists, func(v proto.MailList) bool { return v.Local == local }), x)
		return rt.s.othersList(ctx, o, x.Members)
	})
}

func (rt *router) listDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	local := strings.ToLower(r.PathValue("local"))
	rt.changeFeatures(w, r, p, "mail.list.delete", local, func(_ context.Context, _ *store.Domain, _ *store.User, f *store.MailFeatures) error {
		n := len(f.Lists)
		f.Lists = slices.DeleteFunc(f.Lists, func(v proto.MailList) bool { return v.Local == local })
		if len(f.Lists) == n {
			return store.ErrNotFound
		}
		return nil
	})
}

func (rt *router) replyPut(w http.ResponseWriter, r *http.Request, p *principal) {
	local, kind := strings.ToLower(r.PathValue("local")), r.PathValue("kind")
	var req struct {
		Subject      string `json:"subject"`
		Body         string `json:"body"`
		Starts       string `json:"starts"`
		Ends         string `json:"ends"`
		IntervalDays int    `json:"interval_days"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.changeFeatures(w, r, p, "mail.reply.save", local, func(_ context.Context, _ *store.Domain, _ *store.User, f *store.MailFeatures) error {
		f.Replies = append(slices.DeleteFunc(f.Replies, func(v proto.MailReply) bool { return v.Local == local && v.Kind == kind }),
			proto.MailReply{Local: local, Kind: kind, Subject: req.Subject, Body: req.Body, Starts: req.Starts, Ends: req.Ends, IntervalDays: req.IntervalDays})
		return nil
	})
}

func (rt *router) replyDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	local, kind := strings.ToLower(r.PathValue("local")), r.PathValue("kind")
	rt.changeFeatures(w, r, p, "mail.reply.delete", local, func(_ context.Context, _ *store.Domain, _ *store.User, f *store.MailFeatures) error {
		n := len(f.Replies)
		f.Replies = slices.DeleteFunc(f.Replies, func(v proto.MailReply) bool { return v.Local == local && v.Kind == kind })
		if len(f.Replies) == n {
			return store.ErrNotFound
		}
		return nil
	})
}

func (rt *router) spamPut(w http.ResponseWriter, r *http.Request, p *principal) {
	var req proto.MailSpam
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	req.Allow, req.Block = lowered(req.Allow), lowered(req.Block)
	rt.changeFeatures(w, r, p, "mail.spam.save", "", func(_ context.Context, _ *store.Domain, _ *store.User, f *store.MailFeatures) error {
		f.Spam = &req
		return nil
	})
}

// serverMailUpgrade adds this version's mail features to a mail server installed earlier. It
// installs packages as root, so it asks for the password like the other installs.
func (rt *router) serverMailUpgrade(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "mail.upgrade", "server", "mail", "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	if !rt.needMail(w, r) {
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActMailUpgrade, p.actor(), struct{}{}, nil); err != nil {
		rt.s.auditLog(r, p, "mail.upgrade", "server", "mail", "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "mail.upgrade", "server", "mail", "success", nil)
	writeJSON(w, 202, map[string]string{"status": "queued"})
}
