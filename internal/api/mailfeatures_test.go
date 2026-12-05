package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

// synced is the mail domain as it was last sent to the agent.
func (w *webFix) synced(t *testing.T) proto.MailDomain {
	t.Helper()
	var a proto.MailSyncArgs
	if err := json.Unmarshal([]byte(strings.TrimPrefix(w.lastCall("mail.sync "), "mail.sync ")), &a); err != nil || len(a.Domains) != 1 {
		t.Fatalf("%v %+v", err, a)
	}
	return a.Domains[0]
}

func featureFix(t *testing.T) (*webFix, int64) {
	w := newWebFix(t)
	w.enableMail(t)
	w.agent.mail = proto.MailStatusResult{Supported: true, Features: true}
	id := w.mailDomain(t)
	if r := w.req(w.admin, "POST", "/api/v1/mail/mailboxes", map[string]any{"domain_id": id, "local_part": "info", "password": "a long password!", "quota_mb": 10}, w.sc, nil); r.Code != 201 {
		t.Fatalf("mailbox: %d %s", r.Code, r.Body.String())
	}
	return w, id
}

func TestMailFeatures(t *testing.T) {
	w, id := featureFix(t)
	call := func(method, what string, body any, want int) {
		t.Helper()
		r := w.req(w.admin, method, fmt.Sprintf("/api/v1/mail/domains/%d/%s", id, what), body, w.sc, nil)
		if r.Code != want {
			t.Fatalf("%s %s: %d %s", method, what, r.Code, r.Body.String())
		}
	}
	call("PUT", "forwarders/sales", map[string]any{"destinations": []string{"Me@Elsewhere.org"}, "keep_copy": false}, 200)
	call("PUT", "replies/autoresponder/info", map[string]any{"subject": "Got it", "body": "Thanks", "interval_days": 1}, 200)
	call("PUT", "replies/vacation/sales", map[string]any{"subject": "Away", "body": "Back soon", "starts": "2026-12-20", "ends": "2026-12-31", "interval_days": 3}, 200)
	call("PUT", "lists/team", map[string]any{"members": []string{"info@example.com", "x@elsewhere.org"}, "restricted": true}, 200)
	call("PUT", "spam", map[string]any{"action": "junk", "level": 6, "allow": []string{"@Good.org"}, "block": []string{}}, 200)
	d := w.synced(t)
	if len(d.Forwarders) != 1 || d.Forwarders[0].To[0] != "me@elsewhere.org" || len(d.Replies) != 2 || len(d.Lists) != 1 || d.Spam == nil || d.Spam.Allow[0] != "@good.org" {
		t.Fatalf("%+v", d)
	}
	r := w.req(w.admin, "GET", "/api/v1/mail/features", nil, w.sc, nil)
	v := r.json()
	if r.Code != 200 || v["ready"] != true || len(v["forwarders"].([]any)) != 1 || len(v["replies"].([]any)) != 2 || len(v["lists"].([]any)) != 1 || len(v["spam"].([]any)) != 1 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}

	// conflicts and nonsense are refused and change nothing
	call("PUT", "lists/info", map[string]any{"members": []string{"x@elsewhere.org"}}, 422)
	call("PUT", "forwarders/team", map[string]any{"destinations": []string{"x@elsewhere.org"}}, 422)
	call("PUT", "forwarders/bad", map[string]any{"destinations": []string{"not an address"}}, 422)
	call("PUT", "replies/autoresponder/ghost", map[string]any{"subject": "s", "body": "b", "interval_days": 1}, 422)
	if r := w.req(w.admin, "POST", "/api/v1/mail/mailboxes", map[string]any{"domain_id": id, "local_part": "team", "password": "a long password!"}, w.sc, nil); r.Code != 409 {
		t.Errorf("mailbox over a list: %d", r.Code)
	}
	if r := w.req(w.admin, "DELETE", fmt.Sprintf("/api/v1/mail/domains/%d", id), nil, w.sc, nil); r.Code != 409 {
		t.Errorf("e-mail off with forwarders and lists: %d", r.Code)
	}

	// a change the mail server refuses is not remembered
	w.agent.failOn = proto.ActMailSync
	call("DELETE", "forwarders/sales", nil, 502)
	w.agent.failOn = ""
	call("PUT", "lists/news", map[string]any{"members": []string{"x@elsewhere.org"}}, 200)
	if d := w.synced(t); len(d.Forwarders) != 1 {
		t.Errorf("forwarder lost: %+v", d.Forwarders)
	}

	// removing a forwarder takes its vacation message with it
	call("DELETE", "forwarders/sales", nil, 200)
	if d := w.synced(t); len(d.Forwarders) != 0 || len(d.Replies) != 1 {
		t.Errorf("%+v", d)
	}
	call("DELETE", "replies/autoresponder/info", nil, 200)
	call("DELETE", "lists/team", nil, 200)
	call("DELETE", "lists/team", nil, 404)
}

func TestMailFeaturesNeedTheNewMailServerAndTheOwner(t *testing.T) {
	w, id := featureFix(t)
	put := func(s *sess) int {
		return w.req(w.admin, "PUT", fmt.Sprintf("/api/v1/mail/domains/%d/forwarders/sales", id), map[string]any{"destinations": []string{"x@elsewhere.org"}}, s, nil).Code
	}
	bob := w.mkUser("bob", "user", &w.boss.ID, nil, false)
	_ = bob
	if c := put(w.login(w.admin, "bob", "passw0rd-bob")); c != 403 && c != 404 {
		t.Errorf("somebody else's domain: %d", c)
	}
	w.agent.mail.Features = false
	if c := put(w.sc); c != 409 {
		t.Errorf("old mail server: %d", c)
	}
	if v := w.req(w.admin, "GET", "/api/v1/mail/features", nil, w.sc, nil).json(); v["ready"] != false {
		t.Errorf("%v", v)
	}
	w.agent.mail.Features = true
	if c := put(w.sc); c != 200 {
		t.Errorf("%d", c)
	}
}

func TestMailServerUpgradeNeedsThePassword(t *testing.T) {
	w, _ := featureFix(t)
	up := func(s *sess, pw string) int {
		return w.req(w.admin, "POST", "/api/v1/server/mail/upgrade", map[string]any{"password": pw}, s, nil).Code
	}
	if c := up(w.sc, "passw0rd-boss"); c != 403 && c != 404 {
		t.Errorf("customer: %d", c)
	}
	if c := up(w.sa, "wrong password!!"); c != 403 {
		t.Errorf("wrong password: %d", c)
	}
	if w.agent.count(proto.ActMailUpgrade) != 0 {
		t.Fatal("agent called")
	}
	if c := up(w.sa, "passw0rd-boss"); c != 202 || w.agent.count(proto.ActMailUpgrade) != 1 {
		t.Errorf("%d", c)
	}
}
