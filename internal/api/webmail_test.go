package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

func (w *webFix) enableWebmail(t *testing.T) {
	t.Helper()
	if err := w.st.SetSetting(context.Background(), "webmail.enabled", "1"); err != nil {
		t.Fatal(err)
	}
}

// aliceBox is a mailbox of alice on a server with mail.
func (w *webFix) aliceBox(t *testing.T) int64 {
	t.Helper()
	w.enableMail(t)
	id := w.mailDomain(t)
	b, err := w.st.CreateMailbox(context.Background(), store.Mailbox{UserID: w.alice.ID, DomainID: id, LocalPart: "info", PasswordHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	return b.ID
}

func (w *webFix) logins() int { return w.agent.count(proto.ActWebmailLogin) }

func (w *webFix) auditRows(t *testing.T, action string) (n int, text string) {
	t.Helper()
	rows, err := w.audit.DB.Query(`SELECT outcome||' '||detail FROM audit_log WHERE action=?`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		n, text = n+1, text+s+"\n"
	}
	return n, text
}

func TestWebmailOpensOwnMailbox(t *testing.T) {
	w := newWebFix(t)
	box := w.aliceBox(t)
	path := fmt.Sprintf("/api/v1/mail/mailboxes/%d/webmail", box)
	if r := w.req(w.admin, "POST", path, nil, w.sc, nil); r.Code != 409 || w.logins() != 0 {
		t.Fatalf("without webmail: %d %s", r.Code, r.Body.String())
	}
	w.enableWebmail(t)
	o := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil)
	wm, _ := o.json()["webmail"].(map[string]any)
	if wm["available"] != true || wm["one_click"] != true || wm["url"] != "https://example.com:2095/" {
		t.Errorf("overview: %v", wm)
	}
	r := w.req(w.admin, "POST", path, nil, w.sc, nil)
	if r.Code != 200 || r.json()["url"] != "https://example.com:2095/?_task=login" || r.json()["expires_in"] != float64(60) {
		t.Fatalf("open: %d %s", r.Code, r.Body.String())
	}
	token, _ := r.json()["token"].(string)
	if !strings.HasPrefix(token, "wm_") || strings.Contains(r.json()["url"].(string), token) {
		t.Errorf("token: %q", token)
	}
	if c := w.lastCall(proto.ActWebmailLogin); !strings.Contains(c, `"address":"info@example.com"`) || !strings.Contains(c, `"username":"alice"`) {
		t.Errorf("agent: %s", c)
	}
	if n, text := w.auditRows(t, "webmail.login"); n != 1 || !strings.Contains(text, "success") || strings.Contains(text, token) {
		t.Errorf("audit: %d %s", n, text)
	}
}

// nobody but the owning account, signed in to the panel itself, opens a mailbox
func TestWebmailRefusals(t *testing.T) {
	w := newWebFix(t)
	box := w.aliceBox(t)
	w.enableWebmail(t)
	path := fmt.Sprintf("/api/v1/mail/mailboxes/%d/webmail", box)
	refused := func(who string, s *sess, hdr map[string]string) {
		t.Helper()
		if r := w.req(w.admin, "POST", path, nil, s, hdr); r.Code < 401 || r.Code > 409 || strings.Contains(r.Body.String(), "wm_") {
			t.Errorf("%s: %d %s", who, r.Code, r.Body.String())
		}
	}
	refused("administrator", w.sa, nil)
	if r := w.req(w.admin, "GET", fmt.Sprintf("/api/v1/mail?account_id=%d", w.alice.ID), nil, w.sa, nil); r.json()["webmail"].(map[string]any)["one_click"] != false {
		t.Errorf("administrator is offered one-click: %s", r.Body.String())
	}
	rita := w.mkUser("rita", "reseller", nil, nil, false)
	if _, err := w.st.DB.Exec(`UPDATE users SET parent_id=? WHERE id=?`, rita.ID, w.alice.ID); err != nil {
		t.Fatal(err)
	}
	refused("reseller of the account", w.login(w.admin, "rita", "passw0rd-rita"), nil)
	w.mkUser("mallory", "user", &w.boss.ID, &w.pkg.ID, true)
	refused("another customer", w.login(w.admin, "mallory", "passw0rd-mallory"), nil)
	tok := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "write"}}, w.sc, nil)
	raw, _ := tok.json()["token"].(string)
	if raw == "" {
		t.Fatalf("token: %d %s", tok.Code, tok.Body.String())
	}
	refused("API token", nil, map[string]string{"Authorization": "Bearer " + raw})

	if _, err := w.st.DB.Exec(`UPDATE sessions SET impersonator_id=? WHERE user_id=?`, w.boss.ID, w.alice.ID); err != nil {
		t.Fatal(err)
	}
	refused("impersonated session", w.sc, nil)
	if _, err := w.st.DB.Exec(`UPDATE sessions SET impersonator_id=NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.st.DB.Exec(`UPDATE mailboxes SET status='suspended' WHERE id=?`, box); err != nil {
		t.Fatal(err)
	}
	refused("suspended mailbox", w.sc, nil)
	if _, err := w.st.DB.Exec(`UPDATE mailboxes SET status='active'`); err != nil {
		t.Fatal(err)
	}
	if err := w.st.SetUserStatus(context.Background(), w.alice.ID, "suspended", nil); err != nil {
		t.Fatal(err)
	}
	refused("suspended account", w.sc, nil)
	if w.logins() != 0 {
		t.Errorf("a refused request reached the agent: %v", w.agent.calls)
	}
}

func TestWebmailServerInstall(t *testing.T) {
	w := newWebFix(t)
	w.agent.webmail = proto.WebmailStatusResult{Supported: true}
	post := func(pass string, s *sess) resp {
		return w.req(w.admin, "POST", "/api/v1/server/webmail/install", map[string]any{"password": pass}, s, nil)
	}
	if r := w.req(w.admin, "GET", "/api/v1/server/webmail", nil, w.sc, nil); r.Code != 403 {
		t.Errorf("user status: %d", r.Code)
	}
	if r := post("passw0rd-alice", w.sc); r.Code != 403 {
		t.Errorf("user install: %d", r.Code)
	}
	if r := post("passw0rd-boss", w.sa); r.Code != 409 {
		t.Errorf("without mail: %d %s", r.Code, r.Body.String())
	}
	w.enableMail(t)
	if r := post("wrong", w.sa); r.Code != 403 {
		t.Errorf("wrong password: %d", r.Code)
	}
	if _, err := w.st.DB.Exec(`UPDATE sessions SET impersonator_id=? WHERE user_id=?`, w.alice.ID, w.boss.ID); err != nil {
		t.Fatal(err)
	}
	if r := post("passw0rd-boss", w.sa); r.Code != 403 {
		t.Errorf("impersonating: %d", r.Code)
	}
	_, _ = w.st.DB.Exec(`UPDATE sessions SET impersonator_id=NULL`)
	if w.agent.count(proto.ActWebmailInstall) != 0 {
		t.Fatalf("a refused request reached the agent: %v", w.agent.calls)
	}
	if r := post("passw0rd-boss", w.sa); r.Code != 202 {
		t.Fatalf("install: %d %s", r.Code, r.Body.String())
	}
	w.agent.webmail = proto.WebmailStatusResult{Supported: true, State: "installing"}
	if r := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil); r.json()["webmail"].(map[string]any)["available"] != false {
		t.Errorf("early: %s", r.Body.String())
	}
	w.agent.webmail = proto.WebmailStatusResult{Supported: true, State: "done"}
	if r := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil); r.json()["webmail"].(map[string]any)["available"] != true {
		t.Errorf("after: %s", r.Body.String())
	}
	if r := w.req(w.admin, "GET", "/api/v1/server/webmail", nil, w.sa, nil); r.json()["installed"] != true {
		t.Errorf("status: %s", r.Body.String())
	}
	if r := post("passw0rd-boss", w.sa); r.Code != 409 {
		t.Errorf("second install: %d", r.Code)
	}
}

// when an upgrade cannot set webmail up again, the administrator can retry from the panel
func TestWebmailServerRetryAfterFailedUpgrade(t *testing.T) {
	w := newWebFix(t)
	w.enableMail(t)
	w.enableWebmail(t)
	status := func(state string, installed bool) {
		t.Helper()
		w.agent.webmail = proto.WebmailStatusResult{Supported: true, State: state}
		if r := w.req(w.admin, "GET", "/api/v1/server/webmail", nil, w.sa, nil); r.json()["installed"] != installed {
			t.Errorf("%q: %s", state, r.Body.String())
		}
	}
	post := func() int {
		return w.req(w.admin, "POST", "/api/v1/server/webmail/install", map[string]any{"password": "passw0rd-boss"}, w.sa, nil).Code
	}
	status("done", true)
	if c := post(); c != 409 {
		t.Errorf("working webmail reinstalled: %d", c)
	}
	status("failed", false)
	if c := post(); c != 202 {
		t.Errorf("retry refused: %d", c)
	}
	status("installing", false)
}
