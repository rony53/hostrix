package api

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxEditBytes = 768 << 10 // larger files are transferred with upload/download, not the editor

func (s *Server) fs(ctx context.Context, p *principal, t *store.User, req proto.FSRequest) (*proto.FSResponse, error) {
	var out proto.FSResponse
	err := s.Agent.Call(ctx, proto.ActFS, p.actor(), proto.FSArgs{Username: t.Username, UID: *t.UID, Req: req}, &out)
	return &out, err
}

// fsTarget resolves the account and rejects suspended accounts for non-admins.
func (rt *router) fsTarget(w http.ResponseWriter, r *http.Request, p *principal) *store.User {
	t := rt.hostingAccount(w, r, p)
	if t == nil {
		return nil
	}
	if t.Status != "active" && p.User.Role == "user" {
		writeProblem(w, 403, "account_suspended", "Account suspended", "", nil)
		return nil
	}
	return t
}

func isAdminish(p *principal) bool { return p.User.Role == "admin" }

func qInt(r *http.Request, name string) int64 {
	v, _ := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	return v
}

func (rt *router) fsList(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "list", Path: r.URL.Query().Get("path"), Offset: qInt(r, "offset"), Length: qInt(r, "limit")})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if resp.Entries == nil {
		resp.Entries = []proto.FSEntry{}
	}
	writeJSON(w, 200, map[string]any{"entries": resp.Entries, "total": resp.Count})
}

func (rt *router) fsStat(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "stat", Path: r.URL.Query().Get("path")})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	writeJSON(w, 200, map[string]any{"stat": resp.Stat})
}

// readAll fetches a file in chunks (bounded by max) for the editor.
func (rt *router) readAll(ctx context.Context, p *principal, t *store.User, pth string, max int64) ([]byte, int64, error) {
	var buf []byte
	var off int64
	for {
		resp, err := rt.s.fs(ctx, p, t, proto.FSRequest{Op: "read", Path: pth, Offset: off, Length: proto.MaxChunk})
		if err != nil {
			return nil, 0, err
		}
		if resp.Size > max {
			return nil, resp.Size, errTooLarge
		}
		buf = append(buf, resp.Data...)
		off += int64(len(resp.Data))
		if resp.EOF || len(resp.Data) == 0 {
			return buf, resp.Size, nil
		}
	}
}

var errTooLarge = fmt.Errorf("file too large")

func (rt *router) fsContentGet(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	data, size, err := rt.readAll(r.Context(), p, t, r.URL.Query().Get("path"), maxEditBytes)
	if err == errTooLarge {
		writeProblem(w, 413, "too_large", "File too large to edit", fmt.Sprintf("%d bytes; download it instead", size), nil)
		return
	}
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		writeJSON(w, 200, map[string]any{"binary": true, "size": size})
		return
	}
	writeJSON(w, 200, map[string]any{"binary": false, "size": size, "content": string(data)})
}

func newUploadID() string { return strconv.FormatInt(time.Now().UnixNano(), 36) + "edit" }

func (rt *router) fsContentPut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(req.Content) > maxEditBytes {
		writeProblem(w, 413, "too_large", "File too large to save from the editor", "", nil)
		return
	}
	id := newUploadID()
	data := []byte(req.Content)
	for off := 0; off == 0 || off < len(data); off += proto.MaxChunk {
		end := min(off+proto.MaxChunk, len(data))
		if _, err := s.fs(r.Context(), p, t, proto.FSRequest{Op: "put", Dest: req.Path, UploadID: id, Offset: int64(off), Data: data[off:end], Overwrite: true}); err != nil {
			_, _ = s.fs(r.Context(), p, t, proto.FSRequest{Op: "abort", Dest: req.Path, UploadID: id})
			s.fail(w, r, err, isAdminish(p))
			return
		}
		if end == len(data) {
			break
		}
	}
	if _, err := s.fs(r.Context(), p, t, proto.FSRequest{Op: "commit", Dest: req.Path, UploadID: id, Overwrite: true}); err != nil {
		_, _ = s.fs(r.Context(), p, t, proto.FSRequest{Op: "abort", Dest: req.Path, UploadID: id})
		s.fail(w, r, err, isAdminish(p))
		return
	}
	writeJSON(w, 200, map[string]any{"saved": true, "size": len(data)})
}

// fsUpload receives one raw chunk. final=true commits the file.
func (rt *router) fsUpload(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	q := r.URL.Query()
	if r.ContentLength < 0 || r.ContentLength > proto.MaxChunk {
		s.fail(w, r, fmt.Errorf("%w: chunk must be at most %d bytes", validate.ErrInvalid, proto.MaxChunk), false)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, proto.MaxChunk+1))
	if err != nil || len(data) > proto.MaxChunk {
		s.fail(w, r, fmt.Errorf("%w: invalid chunk", validate.ErrInvalid), false)
		return
	}
	overwrite := q.Get("overwrite") == "true"
	if _, err := s.fs(r.Context(), p, t, proto.FSRequest{Op: "put", Dest: q.Get("path"), UploadID: q.Get("upload_id"), Offset: qInt(r, "offset"), Data: data, Overwrite: overwrite}); err != nil {
		s.fail(w, r, err, isAdminish(p))
		return
	}
	if q.Get("final") == "true" {
		if _, err := s.fs(r.Context(), p, t, proto.FSRequest{Op: "commit", Dest: q.Get("path"), UploadID: q.Get("upload_id"), Overwrite: overwrite}); err != nil {
			_, _ = s.fs(r.Context(), p, t, proto.FSRequest{Op: "abort", Dest: q.Get("path"), UploadID: q.Get("upload_id")})
			s.fail(w, r, err, isAdminish(p))
			return
		}
	}
	writeJSON(w, 200, map[string]any{"received": len(data), "final": q.Get("final") == "true"})
}

func (rt *router) fsUploadAbort(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	q := r.URL.Query()
	if _, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "abort", Dest: q.Get("path"), UploadID: q.Get("upload_id")}); err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fsDownload streams a file chunk by chunk; the write deadline is extended per chunk so large
// downloads are not cut by the server-wide write timeout.
func (rt *router) fsDownload(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	pth := r.URL.Query().Get("path")
	st, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "stat", Path: pth})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if st.Stat.Type != "file" {
		rt.s.fail(w, r, fmt.Errorf("%w: not a regular file", validate.ErrInvalid), false)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(pth)}))
	h.Set("Content-Length", strconv.FormatInt(st.Stat.Size, 10))
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("Cache-Control", "no-store")
	rc := http.NewResponseController(w)
	var off int64
	for off < st.Stat.Size {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "read", Path: pth, Offset: off, Length: proto.MaxChunk})
		if err != nil || len(resp.Data) == 0 {
			return // headers are already sent: abort the connection so the client sees a truncated download
		}
		if _, err := w.Write(resp.Data); err != nil {
			return
		}
		off += int64(len(resp.Data))
	}
}

type pathReq struct {
	Path      string `json:"path"`
	Parents   bool   `json:"parents"`
	Overwrite bool   `json:"overwrite"`
}

// simple wraps handlers that take a JSON body, run one op and return {} on success.
func (rt *router) simple(build func(body map[string]any) (proto.FSRequest, error), audit string) authedFn {
	return func(w http.ResponseWriter, r *http.Request, p *principal) {
		t := rt.fsTarget(w, r, p)
		if t == nil {
			return
		}
		var body map[string]any
		if err := readJSON(r, &body); err != nil {
			rt.s.fail(w, r, err, false)
			return
		}
		req, err := build(body)
		if err != nil {
			rt.s.fail(w, r, err, false)
			return
		}
		resp, err := rt.s.fs(r.Context(), p, t, req)
		if err != nil {
			rt.s.fail(w, r, err, isAdminish(p))
			return
		}
		if audit != "" {
			rt.s.auditLog(r, p, audit, "account", idStr(t.ID), "success", map[string]any{"path": req.Path})
		}
		writeJSON(w, 200, map[string]any{"ok": true, "count": resp.Count, "skipped": resp.Size})
	}
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func flag(m map[string]any, k string) bool  { b, _ := m[k].(bool); return b }
func strs(m map[string]any, k string) []string {
	var out []string
	if a, ok := m[k].([]any); ok {
		for _, v := range a {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func need(m map[string]any, keys ...string) error {
	for _, k := range keys {
		if s, _ := m[k].(string); s == "" {
			return fmt.Errorf("%w: %s is required", validate.ErrInvalid, k)
		}
	}
	return nil
}

func (rt *router) fsMkdir() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "mkdir", Path: str(b, "path"), Overwrite: flag(b, "parents")}, need(b, "path")
	}, "")
}
func (rt *router) fsTouch() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "touch", Path: str(b, "path")}, need(b, "path")
	}, "")
}
func (rt *router) fsMove() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "move", Path: str(b, "from"), Dest: str(b, "to"), Overwrite: flag(b, "overwrite")}, need(b, "from", "to")
	}, "")
}
func (rt *router) fsCopy() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "copy", Path: str(b, "from"), Dest: str(b, "to"), Overwrite: flag(b, "overwrite")}, need(b, "from", "to")
	}, "")
}
func (rt *router) fsDelete() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		ps := strs(b, "paths")
		if len(ps) == 0 || len(ps) > 500 {
			return proto.FSRequest{}, fmt.Errorf("%w: 1-500 paths required", validate.ErrInvalid)
		}
		return proto.FSRequest{Op: "delete", Paths: ps, Permanent: flag(b, "permanent"), Path: ps[0]}, nil
	}, "file.delete")
}
func (rt *router) fsChmod() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		if err := need(b, "path", "mode"); err != nil {
			return proto.FSRequest{}, err
		}
		m, err := strconv.ParseUint(str(b, "mode"), 8, 32)
		if err != nil || m > 0o777 {
			return proto.FSRequest{}, fmt.Errorf("%w: mode must be octal 000-777, e.g. 0644 (setuid/setgid/sticky are not allowed)", validate.ErrInvalid)
		}
		return proto.FSRequest{Op: "chmod", Path: str(b, "path"), Mode: uint32(m)}, nil
	}, "file.chmod")
}
func (rt *router) fsArchive() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		ps := strs(b, "paths")
		if len(ps) == 0 || len(ps) > 500 {
			return proto.FSRequest{}, fmt.Errorf("%w: 1-500 paths required", validate.ErrInvalid)
		}
		return proto.FSRequest{Op: "archive", Paths: ps, Dest: str(b, "dest"), Format: str(b, "format"), Overwrite: flag(b, "overwrite")}, need(b, "dest")
	}, "file.archive")
}
func (rt *router) fsExtract() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "extract", Path: str(b, "path"), Dest: str(b, "dest"), Overwrite: flag(b, "overwrite")}, need(b, "path")
	}, "file.extract")
}
func (rt *router) fsTrashRestore() authedFn {
	return rt.simple(func(b map[string]any) (proto.FSRequest, error) {
		return proto.FSRequest{Op: "trash.restore", TrashID: str(b, "id")}, need(b, "id")
	}, "")
}
func (rt *router) fsTrashEmpty() authedFn {
	return rt.simple(func(map[string]any) (proto.FSRequest, error) { return proto.FSRequest{Op: "trash.empty"}, nil }, "file.trash.empty")
}

func (rt *router) fsTrashList(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "trash.list"})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if resp.Trash == nil {
		resp.Trash = []proto.TrashItem{}
	}
	writeJSON(w, 200, map[string]any{"items": resp.Trash})
}

func (rt *router) fsSearch(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "search", Path: r.URL.Query().Get("path"), Query: r.URL.Query().Get("q")})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if resp.Paths == nil {
		resp.Paths = []string{}
	}
	writeJSON(w, 200, map[string]any{"paths": resp.Paths})
}

func (rt *router) fsUsage(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.fsTarget(w, r, p)
	if t == nil {
		return
	}
	resp, err := rt.s.fs(r.Context(), p, t, proto.FSRequest{Op: "usage", Path: r.URL.Query().Get("path")})
	if err != nil {
		rt.s.fail(w, r, err, isAdminish(p))
		return
	}
	if resp.Usage == nil {
		resp.Usage = []proto.FSEntry{}
	}
	writeJSON(w, 200, map[string]any{"bytes": resp.Size, "files": resp.Count, "top": resp.Usage})
}
