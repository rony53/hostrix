package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

type fsRec struct {
	mu   sync.Mutex
	reqs []proto.FSArgs
}

func (f *fsRec) add(a proto.FSArgs) { f.mu.Lock(); f.reqs = append(f.reqs, a); f.mu.Unlock() }
func (f *fsRec) ops() []string {
	var o []string
	for _, r := range f.reqs {
		o = append(o, r.Req.Op)
	}
	return o
}

// rawPost sends a binary body (the upload endpoint) with the session's CSRF token.
func (w *webFix) rawPost(path string, body []byte, s *sess) resp {
	r := httptest.NewRequest("POST", path, bytes.NewReader(body))
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("Content-Type", "application/octet-stream")
	r.AddCookie(&http.Cookie{Name: s.name, Value: s.cookie})
	r.Header.Set("X-CSRF-Token", s.csrf)
	rec := httptest.NewRecorder()
	w.admin.ServeHTTP(rec, r)
	return resp{rec}
}

func TestFilesListAndAccess(t *testing.T) {
	w := newWebFix(t)
	rec := &fsRec{}
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		rec.add(a)
		return &proto.FSResponse{Entries: []proto.FSEntry{{Name: "public_html", Type: "dir"}, {Name: "a.txt", Type: "file", Size: 3}}, Count: 2}, nil
	}
	r := w.req(w.admin, "GET", "/api/v1/files/list?path=public_html&limit=10", nil, w.sc, nil)
	if r.Code != 200 || len(r.json()["entries"].([]any)) != 2 || r.json()["total"].(float64) != 2 {
		t.Fatalf("list: %d %s", r.Code, r.Body.String())
	}
	if a := rec.reqs[0]; a.Username != "alice" || a.UID != 10000 || a.Req.Op != "list" || a.Req.Path != "public_html" || a.Req.Length != 10 {
		t.Errorf("agent request: %+v", a)
	}
	// another user cannot read alice's files via account_id
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "GET", "/api/v1/files/list?account_id="+idStr(w.alice.ID), nil, sb, nil); r.Code != 404 {
		t.Errorf("cross-account list: %d", r.Code)
	}
	if n := len(rec.reqs); n != 1 {
		t.Errorf("agent called %d times", n)
	}
	// an administrator may browse for a customer; a foreign reseller may not
	if r := w.req(w.admin, "GET", "/api/v1/files/list?account_id="+idStr(w.alice.ID), nil, w.sa, nil); r.Code != 200 {
		t.Errorf("admin list: %d", r.Code)
	}
	res := w.mkUser("resone", "reseller", &w.boss.ID, nil, false)
	sr := w.login(w.admin, "resone", "passw0rd-resone")
	if r := w.req(w.admin, "GET", "/api/v1/files/list?account_id="+idStr(w.alice.ID), nil, sr, nil); r.Code != 404 {
		t.Errorf("foreign reseller list: %d", r.Code)
	}
	_ = res
	// no hosting => 422, suspended user => 403
	if r := w.req(w.admin, "GET", "/api/v1/files/list", nil, w.sa, nil); r.Code != 422 {
		t.Errorf("admin without hosting: %d", r.Code)
	}
	_ = w.st.SetUserStatus(context.Background(), w.alice.ID, "suspended", nil)
	if r := w.req(w.admin, "GET", "/api/v1/files/list", nil, w.sc, nil); r.Code != 401 {
		t.Errorf("suspended session must be rejected: %d", r.Code)
	}
}

func TestFilesErrorMapping(t *testing.T) {
	w := newWebFix(t)
	for code, want := range map[string]int{proto.CodeNotFound: 404, proto.CodeConflict: 409, proto.CodeForbidden: 403, proto.CodeInvalid: 422} {
		code := code
		w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
			return nil, &proto.Error{Code: code, Message: "nope", Detail: "internal path /secret"}
		}
		r := w.req(w.admin, "GET", "/api/v1/files/list", nil, w.sc, nil)
		if r.Code != want {
			t.Errorf("%s => %d want %d", code, r.Code, want)
		}
		if strings.Contains(r.Body.String(), "/secret") {
			t.Error("tool detail leaked to a non-admin")
		}
	}
}

func TestFilesOperationsMapping(t *testing.T) {
	w := newWebFix(t)
	rec := &fsRec{}
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) { rec.add(a); return &proto.FSResponse{}, nil }
	post := func(path string, body map[string]any) resp {
		return w.req(w.admin, "POST", "/api/v1/files/"+path, body, w.sc, nil)
	}

	for name, tc := range map[string]struct {
		path string
		body map[string]any
		want int
		chk  func(proto.FSRequest) bool
	}{
		"mkdir":          {"mkdir", map[string]any{"path": "a/b", "parents": true}, 200, func(r proto.FSRequest) bool { return r.Op == "mkdir" && r.Path == "a/b" && r.Overwrite }},
		"touch":          {"touch", map[string]any{"path": "x.txt"}, 200, func(r proto.FSRequest) bool { return r.Op == "touch" }},
		"move":           {"move", map[string]any{"from": "a", "to": "b"}, 200, func(r proto.FSRequest) bool { return r.Op == "move" && r.Path == "a" && r.Dest == "b" }},
		"copy":           {"copy", map[string]any{"from": "a", "to": "b", "overwrite": true}, 200, func(r proto.FSRequest) bool { return r.Op == "copy" && r.Overwrite }},
		"delete trash":   {"delete", map[string]any{"paths": []string{"a", "b"}}, 200, func(r proto.FSRequest) bool { return r.Op == "delete" && len(r.Paths) == 2 && !r.Permanent }},
		"delete forever": {"delete", map[string]any{"paths": []string{"a"}, "permanent": true}, 200, func(r proto.FSRequest) bool { return r.Permanent }},
		"chmod":          {"chmod", map[string]any{"path": "a", "mode": "0644"}, 200, func(r proto.FSRequest) bool { return r.Mode == 0o644 }},
		"archive":        {"archive", map[string]any{"paths": []string{"site"}, "dest": "site.zip", "format": "zip"}, 200, func(r proto.FSRequest) bool { return r.Format == "zip" && r.Dest == "site.zip" }},
		"extract":        {"extract", map[string]any{"path": "site.zip", "dest": "out"}, 200, func(r proto.FSRequest) bool { return r.Op == "extract" && r.Path == "site.zip" }},
		"trash restore":  {"trash/restore", map[string]any{"id": "123-abcdef"}, 200, func(r proto.FSRequest) bool { return r.TrashID == "123-abcdef" }},
		"trash empty":    {"trash/empty", map[string]any{}, 200, func(r proto.FSRequest) bool { return r.Op == "trash.empty" }},
		// rejected before reaching the agent
		"chmod setuid":     {"chmod", map[string]any{"path": "a", "mode": "4755"}, 422, nil},
		"chmod not octal":  {"chmod", map[string]any{"path": "a", "mode": "rwx"}, 422, nil},
		"delete no paths":  {"delete", map[string]any{"paths": []string{}}, 422, nil},
		"move missing to":  {"move", map[string]any{"from": "a"}, 422, nil},
		"mkdir missing":    {"mkdir", map[string]any{}, 422, nil},
		"unknown json key": {"mkdir", map[string]any{"path": "a"}, 200, func(proto.FSRequest) bool { return true }},
	} {
		before := len(rec.reqs)
		r := post(tc.path, tc.body)
		if r.Code != tc.want {
			t.Errorf("%s: %d want %d (%s)", name, r.Code, tc.want, r.Body.String())
			continue
		}
		if tc.want == 200 && (len(rec.reqs) != before+1 || !tc.chk(rec.reqs[len(rec.reqs)-1].Req)) {
			t.Errorf("%s: agent request wrong: %+v", name, rec.reqs[len(rec.reqs)-1].Req)
		}
		if tc.want == 422 && len(rec.reqs) != before {
			t.Errorf("%s: invalid input reached the agent", name)
		}
	}
	// API tokens with read scope may list but not mutate
	tok := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ro", "scopes": []string{"read"}}, w.sc, nil).json()["token"].(string)
	h := map[string]string{"Authorization": "Bearer " + tok}
	if r := w.req(w.admin, "GET", "/api/v1/files/list", nil, nil, h); r.Code != 200 {
		t.Errorf("read token list: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/api/v1/files/mkdir", map[string]any{"path": "x"}, nil, h); r.Code != 403 {
		t.Errorf("read token mkdir: %d", r.Code)
	}
}

func TestFilesChunkedUpload(t *testing.T) {
	w := newWebFix(t)
	rec := &fsRec{}
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) { rec.add(a); return &proto.FSResponse{}, nil }
	chunk := bytes.Repeat([]byte("x"), 1000)
	q := "/api/v1/files/upload?path=public_html/a.bin&upload_id=abcdefgh12&offset=%d&final=%v"
	if r := w.rawPost(fmt.Sprintf(q, 0, false), chunk, w.sc); r.Code != 200 {
		t.Fatalf("chunk 1: %d %s", r.Code, r.Body.String())
	}
	if r := w.rawPost(fmt.Sprintf(q, 1000, true), chunk, w.sc); r.Code != 200 {
		t.Fatalf("chunk 2: %d %s", r.Code, r.Body.String())
	}
	if ops := strings.Join(rec.ops(), ","); ops != "put,put,commit" {
		t.Errorf("ops: %s", ops)
	}
	if rec.reqs[1].Req.Offset != 1000 || len(rec.reqs[1].Req.Data) != 1000 || rec.reqs[2].Req.UploadID != "abcdefgh12" {
		t.Errorf("chunk requests: %+v", rec.reqs[1].Req)
	}
	// oversize chunk rejected without reaching the agent
	n := len(rec.reqs)
	if r := w.rawPost(fmt.Sprintf(q, 0, false), make([]byte, proto.MaxChunk+1), w.sc); r.Code != 422 {
		t.Errorf("oversize chunk: %d", r.Code)
	}
	if len(rec.reqs) != n {
		t.Error("oversize chunk reached the agent")
	}
	// failed commit aborts the temp file
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		rec.add(a)
		if a.Req.Op == "commit" {
			return nil, &proto.Error{Code: proto.CodeConflict, Message: "exists"}
		}
		return &proto.FSResponse{}, nil
	}
	rec.reqs = nil
	if r := w.rawPost(fmt.Sprintf(q, 0, true), chunk, w.sc); r.Code != 409 {
		t.Errorf("conflicting commit: %d", r.Code)
	}
	if ops := strings.Join(rec.ops(), ","); ops != "put,commit,abort" {
		t.Errorf("abort after failed commit: %s", ops)
	}
	// CSRF is enforced for uploads too
	bad := &sess{name: w.sc.name, cookie: w.sc.cookie, csrf: "wrong"}
	if r := w.rawPost(fmt.Sprintf(q, 0, false), chunk, bad); r.Code != 403 {
		t.Errorf("csrf: %d", r.Code)
	}
}

func TestFilesEditorContent(t *testing.T) {
	w := newWebFix(t)
	rec := &fsRec{}
	content := []byte("<?php echo 'hi'; ?>\n")
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		rec.add(a)
		if a.Req.Op == "read" {
			return &proto.FSResponse{Data: content, Size: int64(len(content)), EOF: true}, nil
		}
		return &proto.FSResponse{}, nil
	}
	r := w.req(w.admin, "GET", "/api/v1/files/content?path=index.php", nil, w.sc, nil)
	if r.Code != 200 || r.json()["content"] != string(content) || r.json()["binary"] != false {
		t.Fatalf("get: %d %s", r.Code, r.Body.String())
	}
	// binary content is not sent as text
	content = []byte{0x89, 'P', 'N', 'G', 0, 1, 2}
	if r := w.req(w.admin, "GET", "/api/v1/files/content?path=a.png", nil, w.sc, nil); r.json()["binary"] != true || r.json()["content"] != nil {
		t.Errorf("binary: %s", r.Body.String())
	}
	// too large to edit
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		return &proto.FSResponse{Data: []byte("x"), Size: maxEditBytes + 1}, nil
	}
	if r := w.req(w.admin, "GET", "/api/v1/files/content?path=big.sql", nil, w.sc, nil); r.Code != 413 {
		t.Errorf("large file: %d", r.Code)
	}
	// save: put + commit with overwrite
	rec.reqs = nil
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) { rec.add(a); return &proto.FSResponse{}, nil }
	if r := w.req(w.admin, "PUT", "/api/v1/files/content", map[string]any{"path": "index.php", "content": "<?php // new"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("save: %d %s", r.Code, r.Body.String())
	}
	if ops := strings.Join(rec.ops(), ","); ops != "put,commit" || !rec.reqs[0].Req.Overwrite || string(rec.reqs[0].Req.Data) != "<?php // new" {
		t.Errorf("save ops: %s %+v", ops, rec.reqs[0].Req)
	}
	// a 600 KiB document needs two chunks
	rec.reqs = nil
	big := strings.Repeat("a", 600<<10)
	if r := w.req(w.admin, "PUT", "/api/v1/files/content", map[string]any{"path": "big.txt", "content": big}, w.sc, nil); r.Code != 200 {
		t.Fatalf("big save: %d", r.Code)
	}
	if ops := strings.Join(rec.ops(), ","); ops != "put,put,commit" {
		t.Errorf("chunking: %s", ops)
	}
	// an empty file can be saved
	rec.reqs = nil
	if r := w.req(w.admin, "PUT", "/api/v1/files/content", map[string]any{"path": "empty.txt", "content": ""}, w.sc, nil); r.Code != 200 || strings.Join(rec.ops(), ",") != "put,commit" {
		t.Errorf("empty save: %d %v", r.Code, rec.ops())
	}
}

func TestFilesDownloadStreams(t *testing.T) {
	w := newWebFix(t)
	total := proto.MaxChunk*2 + 123
	data := make([]byte, total)
	for i := range data {
		data[i] = byte(i % 251)
	}
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		switch a.Req.Op {
		case "stat":
			return &proto.FSResponse{Stat: &proto.FSEntry{Name: "my file.zip", Type: "file", Size: int64(total)}}, nil
		case "read":
			end := min(a.Req.Offset+a.Req.Length, int64(total))
			return &proto.FSResponse{Data: data[a.Req.Offset:end], Size: int64(total)}, nil
		}
		return &proto.FSResponse{}, nil
	}
	r := w.req(w.admin, "GET", "/api/v1/files/download?path=dir/my%20file.zip", nil, w.sc, nil)
	if r.Code != 200 || !bytes.Equal(r.Body.Bytes(), data) {
		t.Fatalf("download: %d, %d bytes", r.Code, r.Body.Len())
	}
	if r.Header().Get("Content-Length") != fmt.Sprint(total) || !strings.HasPrefix(r.Header().Get("Content-Disposition"), "attachment;") ||
		!strings.Contains(r.Header().Get("Content-Disposition"), "my file.zip") || r.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("headers: %v", r.Header())
	}
	// directories cannot be downloaded
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		return &proto.FSResponse{Stat: &proto.FSEntry{Name: "d", Type: "dir"}}, nil
	}
	if r := w.req(w.admin, "GET", "/api/v1/files/download?path=d", nil, w.sc, nil); r.Code != 422 {
		t.Errorf("dir download: %d", r.Code)
	}
}

func TestFilesSearchUsageTrash(t *testing.T) {
	w := newWebFix(t)
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		switch a.Req.Op {
		case "search":
			return &proto.FSResponse{Paths: []string{"a/report.txt"}}, nil
		case "usage":
			return &proto.FSResponse{Size: 100, Count: 3, Usage: []proto.FSEntry{{Name: "a", Type: "dir", Size: 100}}}, nil
		case "trash.list":
			return &proto.FSResponse{Trash: []proto.TrashItem{{ID: "1-abcdef", Original: "x.txt", Type: "file"}}}, nil
		}
		return &proto.FSResponse{}, nil
	}
	if r := w.req(w.admin, "GET", "/api/v1/files/search?q=report", nil, w.sc, nil); r.Code != 200 || len(r.json()["paths"].([]any)) != 1 {
		t.Errorf("search: %s", r.Body.String())
	}
	if r := w.req(w.admin, "GET", "/api/v1/files/usage", nil, w.sc, nil); r.Code != 200 || r.json()["bytes"].(float64) != 100 {
		t.Errorf("usage: %s", r.Body.String())
	}
	if r := w.req(w.admin, "GET", "/api/v1/files/trash", nil, w.sc, nil); r.Code != 200 || len(r.json()["items"].([]any)) != 1 {
		t.Errorf("trash: %s", r.Body.String())
	}
}
