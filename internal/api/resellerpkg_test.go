package api

import (
	"context"
	"fmt"
	"testing"

	"github.com/hostrix/hostrix/internal/store"
)

type rsFix struct {
	*webFix
	t *testing.T
}

func newRsFix(t *testing.T) *rsFix { return &rsFix{webFix: newWebFix(t), t: t} }

// plan creates a reseller package as the administrator and returns its id.
func (f *rsFix) plan(body map[string]any) int64 {
	f.t.Helper()
	r := f.req(f.admin, "POST", "/api/v1/reseller-packages", body, f.sa, nil)
	if r.Code != 201 {
		f.t.Fatalf("reseller package: %d %s", r.Code, r.Body.String())
	}
	return int64(r.json()["reseller_package"].(map[string]any)["id"].(float64))
}

func (f *rsFix) reseller(name string, plan int64) (int64, *sess) {
	f.t.Helper()
	r := f.req(f.admin, "POST", "/api/v1/accounts", map[string]any{"username": name, "email": name + "@example.com",
		"password": "passw0rd-" + name, "role": "reseller", "reseller_package_id": plan}, f.sa, nil)
	if r.Code != 201 {
		f.t.Fatalf("reseller: %d %s", r.Code, r.Body.String())
	}
	return int64(r.json()["account"].(map[string]any)["id"].(float64)), f.login(f.admin, name, "passw0rd-"+name)
}

func (f *rsFix) hostingPkg(s *sess, name string, disk, bw int64) int64 {
	f.t.Helper()
	r := f.req(f.admin, "POST", "/api/v1/packages", map[string]any{"name": name, "disk_mb": disk, "bandwidth_mb": bw}, s, nil)
	if r.Code != 201 {
		f.t.Fatalf("package: %d %s", r.Code, r.Body.String())
	}
	return int64(r.json()["package"].(map[string]any)["id"].(float64))
}

func (f *rsFix) customer(s *sess, name string, pkg int64) resp {
	return f.req(f.admin, "POST", "/api/v1/accounts", map[string]any{"username": name, "email": name + "@example.com",
		"password": "passw0rd-" + name, "package_id": pkg, "domain": name + ".test"}, s, nil)
}

func (f *rsFix) overview(id int64, s *sess) (limits, used map[string]any) {
	f.t.Helper()
	r := f.req(f.admin, "GET", fmt.Sprintf("/api/v1/accounts/%d/reseller", id), nil, s, nil)
	if r.Code != 200 {
		f.t.Fatalf("overview: %d %s", r.Code, r.Body.String())
	}
	return r.json()["limits"].(map[string]any), r.json()["used"].(map[string]any)
}

func TestResellerPackagesAreForAdministrators(t *testing.T) {
	f := newRsFix(t)
	id := f.plan(map[string]any{"name": "Gold", "max_accounts": 5})
	_, sr := f.reseller("resel", id)
	for _, s := range []*sess{sr, f.sc} {
		if r := f.req(f.admin, "GET", "/api/v1/reseller-packages", nil, s, nil); r.Code != 403 {
			t.Errorf("list: %d", r.Code)
		}
		if r := f.req(f.admin, "POST", "/api/v1/reseller-packages", map[string]any{"name": "Mine"}, s, nil); r.Code != 403 {
			t.Errorf("create: %d", r.Code)
		}
		if r := f.req(f.admin, "PUT", fmt.Sprintf("/api/v1/reseller-packages/%d", id), map[string]any{"max_accounts": 0}, s, nil); r.Code != 403 {
			t.Errorf("update: %d", r.Code)
		}
		if r := f.req(f.admin, "DELETE", fmt.Sprintf("/api/v1/reseller-packages/%d", id), nil, s, nil); r.Code != 403 {
			t.Errorf("delete: %d", r.Code)
		}
	}
	r := f.req(f.admin, "GET", "/api/v1/reseller-packages", nil, f.sa, nil)
	list := r.json()["reseller_packages"].([]any)
	if r.Code != 200 || len(list) != 1 {
		t.Fatalf("admin list: %d %s", r.Code, r.Body.String())
	}
	if p := list[0].(map[string]any); p["name"] != "Gold" || p["resellers"] != 1.0 || p["can_manage_packages"] != true || p["can_impersonate"] != true {
		t.Errorf("package: %v", p)
	}
}

func TestResellerPackageValidationAndDelete(t *testing.T) {
	f := newRsFix(t)
	for _, bad := range []map[string]any{{"name": ""}, {"name": "x", "max_accounts": -1}, {"name": "x", "max_disk_mb": -5}} {
		if r := f.req(f.admin, "POST", "/api/v1/reseller-packages", bad, f.sa, nil); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	id := f.plan(map[string]any{"name": "Gold"})
	if r := f.req(f.admin, "POST", "/api/v1/reseller-packages", map[string]any{"name": "Gold"}, f.sa, nil); r.Code != 409 {
		t.Errorf("duplicate name: %d", r.Code)
	}
	rid, _ := f.reseller("resel", id)
	path := fmt.Sprintf("/api/v1/reseller-packages/%d", id)
	if r := f.req(f.admin, "DELETE", path, nil, f.sa, nil); r.Code != 409 {
		t.Errorf("a package in use must stay: %d %s", r.Code, r.Body.String())
	}
	if r := f.req(f.admin, "PATCH", fmt.Sprintf("/api/v1/accounts/%d", rid), map[string]any{"reseller_package_id": 0}, f.sa, nil); r.Code != 200 {
		t.Fatalf("unassign: %d %s", r.Code, r.Body.String())
	}
	if limits, _ := f.overview(rid, f.sa); limits["reseller_package_id"] != nil || limits["max_accounts"] != 0.0 {
		t.Errorf("unassigned reseller is unlimited again: %v", limits)
	}
	if r := f.req(f.admin, "DELETE", path, nil, f.sa, nil); r.Code != 204 {
		t.Errorf("delete: %d %s", r.Code, r.Body.String())
	}
}

func TestResellerAccountLimitFollowsPackage(t *testing.T) {
	f := newRsFix(t)
	id := f.plan(map[string]any{"name": "Small", "max_accounts": 1})
	rid, sr := f.reseller("resel", id)
	pkg := f.hostingPkg(sr, "web", 100, 100)
	if r := f.customer(sr, "carol", pkg); r.Code != 201 {
		t.Fatalf("first: %d %s", r.Code, r.Body.String())
	}
	if r := f.customer(sr, "dave", pkg); r.Code != 403 {
		t.Fatalf("over the account limit: %d", r.Code)
	}
	// editing the reseller package applies to its resellers at once
	if r := f.req(f.admin, "PUT", fmt.Sprintf("/api/v1/reseller-packages/%d", id), map[string]any{"max_accounts": 2}, f.sa, nil); r.Code != 200 {
		t.Fatalf("update: %d %s", r.Code, r.Body.String())
	}
	if r := f.customer(sr, "dave", pkg); r.Code != 201 {
		t.Errorf("after raising the limit: %d %s", r.Code, r.Body.String())
	}
	limits, used := f.overview(rid, sr)
	if limits["package_name"] != "Small" || limits["max_accounts"] != 2.0 || used["accounts"] != 2.0 || used["disk_mb"] != 200.0 || used["bandwidth_mb"] != 200.0 {
		t.Errorf("overview: %v %v", limits, used)
	}
}

func TestResellerAllocationLimits(t *testing.T) {
	for _, field := range []string{"max_disk_mb", "max_bandwidth_mb"} {
		t.Run(field, func(t *testing.T) {
			f := newRsFix(t)
			rid, sr := f.reseller("resel", f.plan(map[string]any{"name": "Capped", field: 250}))
			small := f.hostingPkg(sr, "small", 100, 100)
			big := f.hostingPkg(sr, "big", 200, 200)
			unlimited := f.hostingPkg(sr, "unlimited", 0, 0)
			if r := f.customer(sr, "carol", unlimited); r.Code != 403 {
				t.Errorf("an unlimited plan escapes the allowance: %d", r.Code)
			}
			r := f.customer(sr, "carol", small)
			if r.Code != 201 {
				t.Fatalf("carol: %d %s", r.Code, r.Body.String())
			}
			carol := int64(r.json()["account"].(map[string]any)["id"].(float64))
			if r := f.customer(sr, "dave", big); r.Code != 403 {
				t.Errorf("over the allowance: %d", r.Code)
			}
			// changing the plan of an account replaces its share, it does not add to it
			if r := f.req(f.admin, "PATCH", fmt.Sprintf("/api/v1/accounts/%d", carol), map[string]any{"package_id": big}, sr, nil); r.Code != 200 {
				t.Errorf("200 of 250: %d %s", r.Code, r.Body.String())
			}
			if r := f.req(f.admin, "PATCH", fmt.Sprintf("/api/v1/accounts/%d", carol), map[string]any{"package_id": unlimited}, sr, nil); r.Code != 403 {
				t.Errorf("switching to unlimited: %d", r.Code)
			}
			// nor can the reseller grow a plan that is already handed out
			for _, v := range []int{300, 0} {
				body := map[string]any{"disk_mb": v, "bandwidth_mb": v}
				if r := f.req(f.admin, "PUT", fmt.Sprintf("/api/v1/packages/%d", big), body, sr, nil); r.Code != 403 {
					t.Errorf("growing a used plan to %d: %d", v, r.Code)
				}
			}
			if _, used := f.overview(rid, sr); used["disk_mb"] != 200.0 {
				t.Errorf("used: %v", used)
			}
		})
	}
}

func TestResellerOvercommitSkipsAllocation(t *testing.T) {
	f := newRsFix(t)
	_, sr := f.reseller("resel", f.plan(map[string]any{"name": "Over", "max_disk_mb": 50, "allow_overcommit": true}))
	if r := f.customer(sr, "carol", f.hostingPkg(sr, "big", 500, 500)); r.Code != 201 {
		t.Errorf("overcommit: %d %s", r.Code, r.Body.String())
	}
}

func TestResellerWithoutPackageManagementUsesServerPlans(t *testing.T) {
	f := newRsFix(t)
	shell := store.DefaultPackage(f.boss.ID, "shell")
	shell.AllowShell = true
	sp, err := f.st.CreatePackage(context.Background(), shell)
	if err != nil {
		t.Fatal(err)
	}
	_, sr := f.reseller("resel", f.plan(map[string]any{"name": "Basic", "can_manage_packages": false}))
	if r := f.req(f.admin, "POST", "/api/v1/packages", map[string]any{"name": "mine"}, sr, nil); r.Code != 403 {
		t.Errorf("create: %d", r.Code)
	}
	r := f.req(f.admin, "GET", "/api/v1/packages", nil, sr, nil)
	list := r.json()["packages"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "P" {
		t.Errorf("only the administrator's ordinary plans are offered: %s", r.Body.String())
	}
	if r := f.customer(sr, "carol", f.pkg.ID); r.Code != 201 {
		t.Errorf("server plan: %d %s", r.Code, r.Body.String())
	}
	if r := f.customer(sr, "dave", sp.ID); r.Code != 422 {
		t.Errorf("a plan with shell access: %d", r.Code)
	}
}

func TestResellerPackageControlsSignInAsCustomer(t *testing.T) {
	f := newRsFix(t)
	_, sr := f.reseller("resel", f.plan(map[string]any{"name": "NoLogin", "can_impersonate": false}))
	r := f.customer(sr, "carol", f.hostingPkg(sr, "web", 100, 100))
	carol := int64(r.json()["account"].(map[string]any)["id"].(float64))
	if r := f.req(f.admin, "POST", fmt.Sprintf("/api/v1/accounts/%d/login-url", carol), nil, sr, nil); r.Code != 403 {
		t.Errorf("sign in as customer: %d", r.Code)
	}
}

func TestResellerPackageAssignmentRules(t *testing.T) {
	f := newRsFix(t)
	id := f.plan(map[string]any{"name": "Gold"})
	rid, sr := f.reseller("resel", id)
	other, _ := f.reseller("other", id)
	body := map[string]any{"username": "erin", "email": "erin@example.com", "password": "passw0rd-erin-x", "role": "reseller", "reseller_package_id": 999}
	if r := f.req(f.admin, "POST", "/api/v1/accounts", body, f.sa, nil); r.Code != 422 {
		t.Errorf("unknown package: %d", r.Code)
	}
	if r := f.req(f.admin, "PATCH", fmt.Sprintf("/api/v1/accounts/%d", rid), map[string]any{"reseller_package_id": 0}, sr, nil); r.Code == 200 {
		t.Error("a reseller lifted its own limits")
	}
	if r := f.req(f.admin, "PATCH", fmt.Sprintf("/api/v1/accounts/%d", f.alice.ID), map[string]any{"reseller_package_id": id}, f.sa, nil); r.Code != 422 {
		t.Errorf("a customer is not a reseller: %d", r.Code)
	}
	if r := f.req(f.admin, "GET", fmt.Sprintf("/api/v1/accounts/%d/reseller", other), nil, sr, nil); r.Code != 404 {
		t.Errorf("another reseller's plan: %d", r.Code)
	}
}
