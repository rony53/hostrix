package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func (e *env) rpc(tok, method string, params any) map[string]any {
	e.t.Helper()
	r := e.req(e.admin, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, nil, bearer(tok))
	if r.Code != 200 {
		e.t.Fatalf("%s: %d %s", method, r.Code, r.Body.String())
	}
	m := r.json()
	if m["jsonrpc"] != "2.0" || m["id"] != 1.0 {
		e.t.Fatalf("%s envelope: %v", method, m)
	}
	return m
}

func (e *env) toolNames(tok string) []string {
	e.t.Helper()
	var out []string
	for _, v := range e.rpc(tok, "tools/list", map[string]any{})["result"].(map[string]any)["tools"].([]any) {
		tool := v.(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		if schema["type"] != "object" || tool["description"] == "" {
			e.t.Errorf("tool %v is incomplete", tool["name"])
		}
		out = append(out, tool["name"].(string))
	}
	return out
}

// call runs a tool and returns its text and whether it failed.
func (e *env) call(tok, name string, args map[string]any) (string, bool) {
	e.t.Helper()
	m := e.rpc(tok, "tools/call", map[string]any{"name": name, "arguments": args})
	if m["error"] != nil {
		b, _ := json.Marshal(m["error"])
		return string(b), true
	}
	res := m["result"].(map[string]any)
	return res["content"].([]any)[0].(map[string]any)["text"].(string), res["isError"] == true
}

func TestMCPTransport(t *testing.T) {
	w := newWebFix(t)
	tok := w.mkToken(w.sc, "read")
	ping := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}

	if r := w.req(w.admin, "POST", "/mcp", ping, nil, nil); r.Code != 401 || r.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/mcp", ping, w.sc, nil); r.Code != 401 {
		t.Errorf("a browser session is not accepted: %d", r.Code)
	}
	h := bearer(tok)
	h["Origin"] = "https://evil.test"
	if r := w.req(w.admin, "POST", "/mcp", ping, nil, h); r.Code != 403 {
		t.Errorf("foreign origin: %d", r.Code)
	}
	if r := w.req(w.admin, "GET", "/mcp", nil, nil, bearer(tok)); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", r.Code)
	}
	r := w.req(w.admin, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, nil, bearer(tok))
	if r.Code != http.StatusAccepted || r.Body.Len() != 0 {
		t.Errorf("notification: %d %q", r.Code, r.Body.String())
	}
	init := w.rpc(tok, "initialize", map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}})["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" || init["serverInfo"].(map[string]any)["name"] != "hostrix" || init["capabilities"].(map[string]any)["tools"] == nil {
		t.Errorf("initialize: %v", init)
	}
	if e := w.rpc(tok, "nope/nope", nil)["error"].(map[string]any); e["code"] != -32601.0 {
		t.Errorf("unknown method: %v", e)
	}
	// the customer port serves customers and refuses administrators, as for the rest of the API
	if r := w.req(w.user, "POST", "/mcp", ping, nil, bearer(tok)); r.Code != 200 {
		t.Errorf("customer on the customer port: %d", r.Code)
	}
	if r := w.req(w.user, "POST", "/mcp", ping, nil, bearer(w.mkToken(w.sa, "read"))); r.Code != 403 {
		t.Errorf("administrator on the customer port: %d", r.Code)
	}
}

func TestMCPToolsFollowRoleAndScope(t *testing.T) {
	w := newWebFix(t)
	has := func(names []string, yes, no []string) {
		t.Helper()
		for _, n := range yes {
			if !slices.Contains(names, n) {
				t.Errorf("missing tool %s in %v", n, names)
			}
		}
		for _, n := range no {
			if slices.Contains(names, n) {
				t.Errorf("tool %s must not be offered", n)
			}
		}
	}
	has(w.toolNames(w.mkToken(w.sc, "read")),
		[]string{"whoami", "list_domains", "get_usage", "list_databases", "api_request"},
		[]string{"create_domain", "create_account", "create_login_url", "get_server_stats"})
	has(w.toolNames(w.mkToken(w.sc, "read", "write")),
		[]string{"create_domain", "delete_domain", "create_mailbox", "write_file", "create_database"},
		[]string{"create_account", "create_login_url", "list_accounts"})
	has(w.toolNames(w.mkToken(w.sa, "read", "write")),
		[]string{"create_account", "suspend_account", "list_accounts", "list_usage", "get_server_stats"},
		[]string{"create_login_url"})
	has(w.toolNames(w.mkToken(w.sa, "read", "login")),
		[]string{"create_login_url", "list_accounts"}, []string{"create_account"})
}

func TestMCPCallsGoThroughTheAPI(t *testing.T) {
	w := newWebFix(t)
	cust := w.mkToken(w.sc, "read", "write")
	admin := w.mkToken(w.sa, "read", "write", "login")

	if text, bad := w.call(cust, "create_domain", map[string]any{"name": "mcp.example.com", "type": "primary"}); bad {
		t.Fatalf("create_domain: %s", text)
	}
	if text, bad := w.call(cust, "list_domains", nil); bad || !strings.Contains(text, "mcp.example.com") {
		t.Errorf("list_domains: %s", text)
	}
	if text, bad := w.call(cust, "get_usage", nil); bad || !strings.Contains(text, `"username":"alice"`) {
		t.Errorf("own usage without naming an account: %s", text)
	}
	if text, bad := w.call(admin, "create_account", map[string]any{"username": "newbie", "email": "n@example.com",
		"password": "S3cure-passw0rd!", "package_id": w.pkg.ID, "domain": "newbie.example.com"}); bad {
		t.Errorf("create_account: %s", text)
	}
	if text, bad := w.call(admin, "create_login_url", map[string]any{"account_id": w.alice.ID}); bad || !strings.Contains(text, "https://example.com:2083/login-link#") {
		t.Errorf("create_login_url: %s", text)
	}
	if text, bad := w.call(admin, "list_domains", map[string]any{"account_id": w.alice.ID}); bad || !strings.Contains(text, "mcp.example.com") {
		t.Errorf("acting for a customer: %s", text)
	}
	if text, bad := w.call(cust, "api_request", map[string]any{"method": "GET", "path": "/api/v1/domains"}); bad || !strings.Contains(text, "mcp.example.com") {
		t.Errorf("api_request: %s", text)
	}
	if text, bad := w.call(cust, "create_domain", map[string]any{"type": "addon"}); !bad || !strings.Contains(text, "name") {
		t.Errorf("missing argument: %s", text)
	}

	// nothing a token may not do becomes possible through MCP
	for name, args := range map[string]map[string]any{
		"someone else's account": {"method": "GET", "path": "/api/v1/accounts/" + idStr(w.boss.ID)},
		"token management":       {"method": "GET", "path": "/api/v1/auth/tokens"},
		"password sign-in":       {"method": "POST", "path": "/api/v1/auth/login"},
		"traversal":              {"method": "GET", "path": "/api/v1/domains/../auth/tokens"},
		"outside the API":        {"method": "POST", "path": "/mcp"},
		"another host":           {"method": "GET", "path": "https://evil.test/api/v1/domains"},
		"sessions only":          {"method": "GET", "path": "/api/v1/server/update"},
	} {
		if text, bad := w.call(cust, "api_request", args); !bad {
			t.Errorf("%s: %s", name, text)
		}
	}
	ro := w.mkToken(w.sc, "read")
	if text, bad := w.call(ro, "create_domain", map[string]any{"name": "no.example.com", "type": "addon"}); !bad {
		t.Errorf("read token used a write tool: %s", text)
	}
	if text, bad := w.call(ro, "api_request", map[string]any{"method": "POST", "path": "/api/v1/databases", "body": map[string]any{"name": "x"}}); !bad {
		t.Errorf("read token wrote through api_request: %s", text)
	}
	if text, bad := w.call(cust, "list_dns_records", map[string]any{"zone_id": "1/records/../.."}); !bad {
		t.Errorf("an id must be a number: %s", text)
	}
}

// A tool that points at a route the API does not have would only fail in a user's hands.
func TestMCPToolsMatchRoutes(t *testing.T) {
	w := newWebFix(t)
	mux := http.NewServeMux()
	(&router{s: w.s, kind: KindAdmin, mux: mux}).routes()
	seen := map[string]bool{}
	for _, tool := range mcpTools {
		if seen[tool.name] {
			t.Errorf("duplicate tool %s", tool.name)
		}
		seen[tool.name] = true
		if tool.path == "" {
			continue
		}
		p := tool.path
		for _, a := range tool.args {
			if a.in == inPath {
				v := "1"
				if a.enum != nil {
					v = a.enum[0]
				}
				p = strings.Replace(p, "{"+a.name+"}", v, 1)
			}
		}
		if strings.Contains(p, "{") {
			t.Errorf("%s: unfilled path %s", tool.name, p)
		}
		if _, pattern := mux.Handler(httptest.NewRequest(tool.method, p, nil)); !strings.HasPrefix(pattern, tool.method+" /api/v1/") {
			t.Errorf("%s: no route for %s %s (matched %q)", tool.name, tool.method, p, pattern)
		}
	}
}
