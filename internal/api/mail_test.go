package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/store"
)

func (w *webFix) enableMail(t *testing.T) {
	t.Helper()
	if err := w.st.SetSetting(context.Background(), "mail.enabled", "1"); err != nil {
		t.Fatal(err)
	}
}

// mailDomain creates alice's primary domain and turns mail on for it.
func (w *webFix) mailDomain(t *testing.T) int64 {
	t.Helper()
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 {
		t.Fatalf("domain: %d %s", r.Code, r.Body.String())
	}
	id := domID(r)
	if r := w.req(w.admin, "POST", fmt.Sprintf("/api/v1/mail/domains/%d", id), nil, w.sc, nil); r.Code != 201 {
		t.Fatalf("mail on: %d %s", r.Code, r.Body.String())
	}
	return id
}

func (w *webFix) lastCall(prefix string) string {
	for i := len(w.agent.calls) - 1; i >= 0; i-- {
		if strings.HasPrefix(w.agent.calls[i], prefix) {
			return w.agent.calls[i]
		}
	}
	return ""
}

func TestMailNeedsTheMailServer(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if got := w.req(w.admin, "POST", fmt.Sprintf("/api/v1/mail/domains/%d", domID(r)), nil, w.sc, nil); got.Code != 409 {
		t.Errorf("mail without a mail server: %d", got.Code)
	}
	if w.agent.count("mail.sync") != 0 {
		t.Error("agent called")
	}
}

func TestMailDomainPublishesDNSAndKeepsTheKeySecret(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	w.enableMail(t)
	w.mailDomain(t)
	zone := w.agent.zones[len(w.agent.zones)-1]
	have := map[string]string{}
	for _, rec := range zone.Records {
		have[rec.Name+"/"+rec.Type] += rec.Content
	}
	if !strings.Contains(have["hostrix._domainkey/TXT"], "v=DKIM1") || !strings.Contains(have["_dmarc/TXT"], "v=DMARC1") {
		t.Errorf("records: %v", have)
	}
	if !strings.Contains(have["@/MX"], "mail.example.com") || strings.Count(have["@/TXT"], "v=spf1") != 1 {
		t.Errorf("MX/SPF must exist exactly once: %v", have)
	}
	if !strings.Contains(w.lastCall("mail.sync"), "PRIVATE KEY") {
		t.Error("the agent did not receive the signing key")
	}
	var enc []byte
	_ = w.st.DB.QueryRow(`SELECT dkim_key_enc FROM mail_domains`).Scan(&enc)
	if len(enc) == 0 || strings.Contains(string(enc), "PRIVATE KEY") {
		t.Error("the signing key must be encrypted in the database")
	}
	r := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil)
	if r.Code != 200 || strings.Contains(r.Body.String(), "PRIVATE KEY") || !strings.Contains(r.Body.String(), "v=DKIM1") {
		t.Errorf("list: %d %s", r.Code, r.Body.String())
	}
}

func TestMailboxLifecycleAndQuota(t *testing.T) {
	w := newWebFix(t)
	w.enableMail(t)
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_mailboxes=1 WHERE id=?`, w.pkg.ID)
	id := w.mailDomain(t)
	mk := func(local, pass string) resp {
		return w.req(w.admin, "POST", "/api/v1/mail/mailboxes", map[string]any{"domain_id": id, "local_part": local, "password": pass, "quota_mb": 100}, w.sc, nil)
	}
	for _, bad := range []resp{mk("../x", "a long password"), mk("info", "short")} {
		if bad.Code != 422 {
			t.Errorf("invalid input: %d", bad.Code)
		}
	}
	r := mk("Info", "a long password")
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "$2a$") {
		t.Error("response leaks the password hash")
	}
	if c := w.lastCall("mail.sync"); !strings.Contains(c, `"local":"info"`) || strings.Contains(c, "a long password") {
		t.Errorf("sync: %s", c)
	}
	if over := mk("sales", "a long password"); over.Code != 403 {
		t.Errorf("quota: %d", over.Code)
	}
	box := int64(r.json()["mailbox"].(map[string]any)["id"].(float64))
	if off := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/mail/domains/%d", id), nil, w.sc, nil); off.Code != 409 {
		t.Errorf("mail off with mailboxes: %d", off.Code)
	}
	if del := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/domains/%d", id), nil, w.sc, nil); del.Code != 409 {
		t.Errorf("domain delete with mail on: %d", del.Code)
	}
	if p := w.req(w.admin, "PATCH", fmt.Sprintf("/api/v1/mail/mailboxes/%d", box), map[string]any{"status": "suspended"}, w.sc, nil); p.Code != 200 {
		t.Fatalf("suspend: %d %s", p.Code, p.Body.String())
	}
	if c := w.lastCall("mail.sync"); !strings.Contains(c, `"login":false`) {
		t.Errorf("suspended mailbox can still sign in: %s", c)
	}
	if d := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/mail/mailboxes/%d", box), nil, w.sc, nil); d.Code != 204 {
		t.Fatalf("delete: %d %s", d.Code, d.Body.String())
	}
	if c := w.lastCall("mail.sync"); !strings.Contains(c, `"purge":[{"domain":"example.com","local":"info"}]`) {
		t.Errorf("stored mail not purged: %s", c)
	}
	if off := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/mail/domains/%d", id), nil, w.sc, nil); off.Code != 204 {
		t.Errorf("mail off: %d %s", off.Code, off.Body.String())
	}
}

func TestMailAgentFailureUndoesTheChange(t *testing.T) {
	w := newWebFix(t)
	w.enableMail(t)
	id := w.mailDomain(t)
	w.agent.failOn = "mail.sync"
	r := w.req(w.admin, "POST", "/api/v1/mail/mailboxes", map[string]any{"domain_id": id, "local_part": "info", "password": "a long password"}, w.sc, nil)
	if r.Code != 502 {
		t.Fatalf("create: %d", r.Code)
	}
	if n, _ := w.st.CountRows(context.Background(), "mailboxes", w.alice.ID); n != 0 {
		t.Error("a refused mailbox stays in the database")
	}
}

func TestMailIsolation(t *testing.T) {
	w := newWebFix(t)
	w.enableMail(t)
	id := w.mailDomain(t)
	w.mkUser("mallory", "user", &w.boss.ID, &w.pkg.ID, true)
	sm := w.login(w.admin, "mallory", "passw0rd-mallory")
	if r := w.req(w.admin, "POST", "/api/v1/mail/mailboxes", map[string]any{"domain_id": id, "local_part": "x", "password": "a long password"}, sm, nil); r.Code != 404 {
		t.Errorf("mailbox on someone else's domain: %d", r.Code)
	}
	b, err := w.st.CreateMailbox(context.Background(), store.Mailbox{UserID: w.alice.ID, DomainID: id, LocalPart: "info", PasswordHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if r := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/mail/mailboxes/%d", b.ID), nil, sm, nil); r.Code != 404 {
		t.Errorf("deleting someone else's mailbox: %d", r.Code)
	}
}
