# Domain Preview Page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A newly added domain gets a good-looking `index.html` preview page crediting Mahbub Hasan.

**Architecture:** The API marks the first `domain.apply` of a new non-alias domain with `PreviewPage`. The agent renders an embedded HTML template and writes it only if that apply also created the document root.

**Tech Stack:** Go 1.26, `html/template`, `os.Root`.

**Spec:** `docs/superpowers/specs/2026-12-03-domain-preview-page-design.md`

## Global Constraints

- Page text: "Your site is live", the domain name, "This is a preview page. Upload your files to public_html to replace it.", author card "MH", "Mahbub Hasan", "Author".
- One self-contained file: inline CSS, soft dark gradient, `<meta name="viewport">`, no scripts, fonts, images or URLs.
- Primary, addon and subdomain only. Never write into a folder that already existed.
- The write must not follow symlinks out of the home; mode 0644, owned by the account.
- Do not stage `internal/agent/install/*` (unrelated uncommitted work). Do not push.

## Review Focus

- Changing an existing domain's document root to a new folder: no page appears.
- Domain add fails after the folder was made, then is retried: the page from the first try stays intact, no error.
- `index.html` already present in a custom document root: unchanged.
- Agent runs with `UMask=0077`: the page is still 0644.
- Git deploy or archive extract into the new folder: a repository or archive that only has `index.htm` is hidden behind the preview `index.html` (known limit of the approved file name; tell the user).

---

### Task 1: Render the page

**Files:**
- Create: `templates/web/preview.html.tmpl`, `internal/agent/web/preview.go`
- Modify: `templates/embed.go` (add `web/*.tmpl` to `go:embed`)
- Test: `internal/agent/web/preview_test.go`

**Interfaces:**
- Produces: `func RenderPreview(domain string) (string, error)` in package `web`

- [ ] **Step 1: Write the failing test**

```go
func TestRenderPreview(t *testing.T) {
	out, err := RenderPreview("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!doctype html>", `name="viewport"`, "Your site is live", "example.com",
		"Upload your files to public_html to replace it.", "Mahbub Hasan", "Author"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"<script", "http://", "https://", "@import", "<img"} {
		if strings.Contains(out, bad) {
			t.Errorf("page must be self-contained, found %q", bad)
		}
	}
	esc, err := RenderPreview("<b>x")
	if err != nil || strings.Contains(esc, "<b>x") {
		t.Errorf("domain not escaped: %v", err)
	}
}
```

- [ ] **Step 2:** Run `go test ./internal/agent/web/ -run TestRenderPreview`. Expected: FAIL, `undefined: RenderPreview`.
- [ ] **Step 3:** Implement with `html/template` parsing `web/preview.html.tmpl` from `templates.FS`, data `{Domain string}`. The template starts with `<!doctype html>`, centres the content, respects `prefers-reduced-motion` if it animates, and wraps long domain names (`overflow-wrap:anywhere`).
- [ ] **Step 4:** Run the same command. Expected: PASS.
- [ ] **Step 5:** Commit the four files: "Add the domain preview page template".

### Task 2: Agent writes the page

**Files:**
- Modify: `internal/proto/web.go` (`DomainSpec`), `internal/agent/actions/web.go` (`domainApply`, step 1), `internal/agent/actions/actions.go` (`Env`, `NewEnv`), `internal/agent/actions/actions_test.go` (`testEnv`), `internal/agent/server/server_test.go` (its `Env` literal)
- Test: `internal/agent/actions/web_test.go`

**Interfaces:**
- Consumes: `web.RenderPreview`
- Produces: `DomainSpec.PreviewPage bool` with tag `json:"preview_page"`; `Env.FChown func(f *os.File, uid, gid int) error` (production `(*os.File).Chown`, tests no-op)

- [ ] **Step 1: Write the failing tests**

```go
func TestDomainApplyWritesPreviewPage(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	s := spec("example.com", 10000, "alice")
	s.PreviewPage = true
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(w.home("alice"), "public_html/index.html")
	if !strings.Contains(read(t, p), "Mahbub Hasan") {
		t.Error("preview page content missing")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	_ = os.WriteFile(p, []byte("mine"), 0o644)
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != "mine" {
		t.Error("re-apply overwrote the user's file")
	}
}

func TestDomainApplyNoPreviewPage(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	// flag off, new folder
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	// flag on, folder already there
	_ = os.MkdirAll(filepath.Join(w.home("alice"), "old"), 0o755)
	s := spec("other.com", 10000, "alice")
	s.DocRoot, s.PreviewPage = "old", true
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"public_html", "old"} {
		if _, err := os.Stat(filepath.Join(w.home("alice"), d, "index.html")); !os.IsNotExist(err) {
			t.Errorf("%s: unexpected index.html (%v)", d, err)
		}
	}
}
```

- [ ] **Step 2:** Run `go test ./internal/agent/actions/ -run Preview`. Expected: FAIL, unknown field `PreviewPage`.
- [ ] **Step 3:** After the `insideHome` check and before `grantWebAccess`, when `created && s.PreviewPage`, call `func (e *Env) writePreview(home string, s *proto.DomainSpec) error`. It opens `os.OpenRoot(home)`, creates `path.Join(s.DocRoot, "index.html")` with `O_WRONLY|O_CREATE|O_EXCL`, writes, `f.Chmod(0o644)`, `e.FChown(f, uid, gid)`. `os.ErrExist` returns nil; any other error fails the apply.
- [ ] **Step 4:** Run `go test ./internal/agent/...`. Expected: PASS.
- [ ] **Step 5:** Commit: "Write a preview page into new document roots".

### Task 3: API asks for the page, and docs

**Files:**
- Modify: `internal/api/domains.go` (`specOpts`, `webSpec`, `domainCreate`), `README.md` (below the "Each website lives in" block: one sentence about the preview page)
- Test: `internal/api/web_test.go`

**Interfaces:**
- Consumes: `proto.DomainSpec.PreviewPage`
- Produces: `specOpts.previewPage bool`

- [ ] **Step 1: Write the failing test**

```go
func TestDomainCreateAsksForPreviewPage(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if !w.agent.specs[0].PreviewPage {
		t.Error("new domain did not ask for a preview page")
	}
	n := len(w.agent.specs)
	id := domID(r)
	if r := w.req(w.admin, "PATCH", "/api/v1/domains/"+idStr(id), map[string]any{"docroot": "elsewhere"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("patch: %d", r.Code)
	}
	if r := w.createDomain(map[string]any{"name": "alias.com", "type": "alias", "parent_id": id}, w.sc, ""); r.Code != 201 {
		t.Fatalf("alias: %d %s", r.Code, r.Body.String())
	}
	for _, s := range w.agent.specs[n:] {
		if s.PreviewPage {
			t.Errorf("unexpected preview page request: %+v", s)
		}
	}
}
```

- [ ] **Step 2:** Run `go test ./internal/api/ -run PreviewPage`. Expected: FAIL, "did not ask for a preview page".
- [ ] **Step 3:** `webSpec` copies `opts.previewPage` into the spec; only the first `syncDomain` call in `domainCreate` sets it, as `created.Type != "alias"`.
- [ ] **Step 4:** Run `go vet ./...` and `go test -count=1 ./...`. Expected: PASS.
- [ ] **Step 5:** Commit: "Give new domains a preview page".
- [ ] **Step 6:** Render the page to a scratch file and check it in a browser at desktop and phone widths.
