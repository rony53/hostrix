package api

import (
	"context"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestMailServerInstallFromThePanel(t *testing.T) {
	w := newWebFix(t)
	w.agent.mail = proto.MailStatusResult{Supported: true}
	if r := w.req(w.admin, "GET", "/api/v1/server/mail", nil, w.sc, nil); r.Code != 403 && r.Code != 404 {
		t.Errorf("user status: %d", r.Code)
	}
	r := w.req(w.admin, "GET", "/api/v1/server/mail", nil, w.sa, nil)
	if r.Code != 200 || r.json()["installed"] != false || r.json()["supported"] != true {
		t.Fatalf("status: %d %s", r.Code, r.Body.String())
	}
	post := func(body map[string]any, s *sess) resp {
		return w.req(w.admin, "POST", "/api/v1/server/mail/install", body, s, nil)
	}
	good := map[string]any{"host": "mail.example.com", "password": "passw0rd-boss"}
	if r := post(good, w.sc); r.Code != 403 && r.Code != 404 {
		t.Errorf("user install: %d", r.Code)
	}
	if r := post(map[string]any{"host": "mail.example.com", "password": "wrong"}, w.sa); r.Code != 403 {
		t.Errorf("wrong password: %d", r.Code)
	}
	if r := post(map[string]any{"host": "example.com", "password": "passw0rd-boss"}, w.sa); r.Code != 422 {
		t.Errorf("apex host: %d", r.Code)
	}
	// a hosted (sub)domain cannot also be the mail server's own name
	d := w.createDomain(map[string]any{"name": "shop.co.uk", "type": "primary"}, w.sc, "")
	if d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body.String())
	}
	if r := post(map[string]any{"host": "shop.co.uk", "password": "passw0rd-boss"}, w.sa); r.Code != 422 {
		t.Errorf("hosted name: %d %s", r.Code, r.Body.String())
	}
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, proto.ActMailInstall) {
			t.Fatalf("a refused request reached the agent: %s", c)
		}
	}
	if r := post(good, w.sa); r.Code != 202 {
		t.Fatalf("install: %d %s", r.Code, r.Body.String())
	}

	// still running: e-mail stays off
	w.agent.mail = proto.MailStatusResult{Supported: true, State: "installing"}
	if r := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil); r.json()["available"] != false {
		t.Errorf("early: %s", r.Body.String())
	}
	// finished while no administrator was looking: the next visitor of the e-mail page gets it
	w.agent.mail = proto.MailStatusResult{Supported: true, State: "done"}
	if r := w.req(w.admin, "GET", "/api/v1/mail", nil, w.sc, nil); r.json()["available"] != true {
		t.Errorf("after: %d %s", r.Code, r.Body.String())
	}
	if w.st.GetSetting(context.Background(), "mail.enabled", "0") != "1" {
		t.Error("setting not saved")
	}
	if r := w.req(w.admin, "GET", "/api/v1/server/mail", nil, w.sa, nil); r.json()["installed"] != true {
		t.Errorf("status: %s", r.Body.String())
	}
	if r := post(good, w.sa); r.Code != 409 {
		t.Errorf("second install: %d", r.Code)
	}
}

// a server set up with "install --mail" has no record, only the setting
func TestMailServerStatusAfterCommandLineInstall(t *testing.T) {
	w := newWebFix(t)
	_ = w.st.SetSetting(context.Background(), "mail.enabled", "1")
	if r := w.req(w.admin, "GET", "/api/v1/server/mail", nil, w.sa, nil); r.json()["installed"] != true {
		t.Errorf("status: %s", r.Body.String())
	}
}
