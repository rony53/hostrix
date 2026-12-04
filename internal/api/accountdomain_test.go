package api

import (
	"context"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func newAccount(name, domain string, pkg int64) map[string]any {
	return map[string]any{"username": name, "email": name + "@example.com", "password": "longenoughpassword", "package_id": pkg, "domain": domain}
}

func TestAccountCreateAddsThePrimaryDomain(t *testing.T) {
	w := newWebFix(t)
	r := w.req(w.admin, "POST", "/api/v1/accounts", newAccount("bobby", "Bobby.Example", w.pkg.ID), w.sa, nil)
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	d := r.json()["domain"].(map[string]any)
	if d["name"] != "bobby.example" || d["type"] != "primary" || d["status"] != "active" || d["docroot"] != "domains/bobby.example/public_html" ||
		d["php_version"] != "8.3" || d["certificate"] == nil {
		t.Errorf("domain: %v", d)
	}
	u, err := w.st.GetUserByUsername(context.Background(), "bobby")
	if err != nil {
		t.Fatal(err)
	}
	if ds, _ := w.st.ListDomains(context.Background(), u.ID); len(ds) != 1 {
		t.Errorf("domains of the new account: %d", len(ds))
	}
}

func TestAccountCreateNeedsAUsableDomain(t *testing.T) {
	w := newWebFix(t)
	for _, bad := range []string{"", "nodot", "has space.com"} {
		if r := w.req(w.admin, "POST", "/api/v1/accounts", newAccount("bobby", bad, w.pkg.ID), w.sa, nil); r.Code != 422 {
			t.Errorf("%q: %d %s", bad, r.Code, r.Body.String())
		}
	}
	if r := w.createDomain(map[string]any{"name": "taken.example", "type": "primary"}, w.sc, ""); r.Code != 201 {
		t.Fatalf("domain: %d %s", r.Code, r.Body.String())
	}
	r := w.req(w.admin, "POST", "/api/v1/accounts", newAccount("bobby", "TAKEN.example", w.pkg.ID), w.sa, nil)
	if r.Code != 409 || r.json()["code"] != "domain_taken" {
		t.Errorf("taken: %d %s", r.Code, r.Body.String())
	}
	res := newAccount("resel", "resel.example", 0)
	delete(res, "package_id")
	res["role"] = "reseller"
	if r := w.req(w.admin, "POST", "/api/v1/accounts", res, w.sa, nil); r.Code != 422 {
		t.Errorf("a reseller has no website: %d", r.Code)
	}
	if n := w.agent.count("account.create"); n != 0 {
		t.Errorf("the agent was asked to create %d accounts", n)
	}
}

func TestAccountCreateIsUndoneWhenTheDomainFails(t *testing.T) {
	w := newWebFix(t)
	w.agent.failOn = proto.ActDomainApply
	r := w.req(w.admin, "POST", "/api/v1/accounts", newAccount("bobby", "bobby.example", w.pkg.ID), w.sa, nil)
	if r.Code != 502 {
		t.Fatalf("want 502, got %d %s", r.Code, r.Body.String())
	}
	if _, err := w.st.GetUserByUsername(context.Background(), "bobby"); err == nil {
		t.Error("the account must not stay behind")
	}
	if w.agent.count("account.delete") != 1 {
		t.Errorf("the system account must be removed: %v", w.agent.calls)
	}
	w.agent.failOn = ""
	if r := w.req(w.admin, "POST", "/api/v1/accounts", newAccount("bobby", "bobby.example", w.pkg.ID), w.sa, nil); r.Code != 201 {
		t.Errorf("retry: %d %s", r.Code, r.Body.String())
	}
}
