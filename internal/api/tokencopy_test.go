package api

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestTokenCanBeCopiedAgainByItsOwnerOnly(t *testing.T) {
	w := newWebFix(t)
	made := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "write"}}, w.sa, nil)
	if made.Code != 201 {
		t.Fatalf("create: %d %s", made.Code, made.Body.String())
	}
	raw, id := made.json()["token"].(string), int64(made.json()["id"].(float64))
	reveal := fmt.Sprintf("/api/v1/auth/tokens/%d/reveal", id)

	var enc []byte
	if err := w.st.DB.QueryRow(`SELECT token_enc FROM api_tokens WHERE id=?`, id).Scan(&enc); err != nil || len(enc) == 0 || bytes.Contains(enc, []byte(raw)) {
		t.Fatalf("the copy must be kept encrypted: %v %d", err, len(enc))
	}
	list := w.req(w.admin, "GET", "/api/v1/auth/tokens", nil, w.sa, nil)
	if first := list.json()["tokens"].([]any)[0].(map[string]any); first["can_copy"] != true || strings.Contains(list.Body.String(), raw) {
		t.Errorf("list: %s", list.Body.String())
	}
	if r := w.req(w.admin, "POST", reveal, nil, w.sa, nil); r.Code != 200 || r.json()["token"] != raw {
		t.Errorf("owner: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", reveal, nil, w.sc, nil); r.Code != 404 {
		t.Errorf("somebody else: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", reveal, nil, nil, bearer(raw)); r.Code != 403 {
		t.Errorf("an API token reading tokens: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", reveal, nil, w.sa, map[string]string{"X-CSRF-Token": "wrong"}); r.Code != 403 {
		t.Errorf("without the CSRF token: %d", r.Code)
	}
	// a copy moved onto another row does not open
	other := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "two"}, w.sa, nil).json()
	if _, err := w.st.DB.Exec(`UPDATE api_tokens SET token_enc=? WHERE id=?`, enc, int64(other["id"].(float64))); err != nil {
		t.Fatal(err)
	}
	if r := w.req(w.admin, "POST", fmt.Sprintf("/api/v1/auth/tokens/%d/reveal", int64(other["id"].(float64))), nil, w.sa, nil); r.Code == 200 {
		t.Errorf("a swapped copy was opened: %s", r.Body.String())
	}
	// tokens from before the update have no copy
	if _, err := w.st.DB.Exec(`UPDATE api_tokens SET token_enc=NULL WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if r := w.req(w.admin, "POST", reveal, nil, w.sa, nil); r.Code != 409 {
		t.Errorf("old token: %d %s", r.Code, r.Body.String())
	}
}
