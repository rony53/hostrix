package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestGitDeployAndWebhook(t *testing.T) {
	w := newWebFix(t)
	count := func(prefix string) (n int) {
		for _, c := range w.agent.calls {
			if strings.HasPrefix(c, prefix) {
				n++
			}
		}
		return n
	}
	add := func(body map[string]any) resp { return w.req(w.admin, "POST", "/api/v1/git", body, w.sc, nil) }
	for _, bad := range []map[string]any{
		{"repo": "file:///etc", "dir": "site"}, {"repo": "git@github.com:a/b.git", "dir": "."},
		{"repo": "git@github.com:a/b.git", "dir": "site", "branch": "--x"},
	} {
		if r := add(bad); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	r := add(map[string]any{"repo": "git@github.com:a/b.git", "dir": "site"})
	if r.Code != 201 || strings.Contains(r.Body.String(), "PRIVATE KEY") || !strings.Contains(r.Body.String(), "ssh-ed25519 ") {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	id := fmt.Sprint(int64(r.json()["deployment"].(map[string]any)["id"].(float64)))
	if r := add(map[string]any{"repo": "git@github.com:a/c.git", "dir": "site"}); r.Code != 409 {
		t.Errorf("same folder twice: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/api/v1/git/"+id+"/deploy", nil, w.sc, nil); r.Code != 200 || count(proto.ActGitDeploy) != 1 || !strings.Contains(r.Body.String(), `"status":"ok"`) {
		t.Fatalf("deploy: %d %s", r.Code, r.Body.String())
	}
	secret := w.req(w.admin, "GET", "/api/v1/git/"+id, nil, w.sc, nil).json()["webhook_secret"].(string)
	push := func(path, body, key string) int {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(body))
		q := httptest.NewRequest(http.MethodPost, "/api/v1/hooks/git/"+path, bytes.NewReader([]byte(body)))
		q.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		q.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		w.admin.ServeHTTP(rec, q)
		w.s.bg.Wait()
		return rec.Code
	}
	main := `{"ref":"refs/heads/main"}`
	if c := push(id, main, "wrong"); c != 401 {
		t.Errorf("bad signature: %d", c)
	}
	if c := push("999", main, secret); c != 401 {
		t.Errorf("unknown deployment: %d", c)
	}
	if c := push(id, `{"ref":"refs/heads/other"}`, secret); c != 200 || count(proto.ActGitDeploy) != 1 {
		t.Errorf("other branch: %d, %d runs", c, count(proto.ActGitDeploy))
	}
	if c := push(id, main, secret); c != 202 || count(proto.ActGitDeploy) != 2 {
		t.Errorf("push: %d, %d runs", c, count(proto.ActGitDeploy))
	}
	w.agent.failOn = proto.ActGitDeploy
	if r := w.req(w.admin, "POST", "/api/v1/git/"+id+"/deploy", nil, w.sc, nil); r.Code != 200 || !strings.Contains(r.Body.String(), `"status":"failed"`) {
		t.Errorf("failure is recorded: %d %s", r.Code, r.Body.String())
	}
	w.agent.failOn = ""
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "GET", "/api/v1/git/"+id, nil, sb, nil); r.Code != 404 {
		t.Errorf("another customer reads the secret: %d", r.Code)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/git/"+id, nil, w.sc, nil); r.Code != 204 || count(proto.ActGitRemove) != 1 {
		t.Errorf("delete: %d %s", r.Code, r.Body.String())
	}
}
