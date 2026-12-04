package api

// MCP (Model Context Protocol) lets a user's AI assistant manage their hosting. It is a thin
// layer over the REST API: every tool call becomes an internal API request carrying the caller's
// token, so authentication, scopes, ownership, validation and auditing are exactly those of the API.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/version"
)

const maxToolText = 200 << 10

var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// mcp serves the streamable HTTP transport; every answer is a single JSON message.
func (rt *router) mcp(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) { // refuses web pages, including DNS rebinding
		writeProblem(w, 403, "csrf", "Forbidden", "cross-origin request refused", nil)
		return
	}
	// only API tokens: a browser cookie would let any page drive the tools
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hostrix"`)
		writeProblem(w, 401, "unauthenticated", "Authentication required", "send an API token: Authorization: Bearer hx_...", nil)
		return
	}
	p, status, msg := rt.authenticate(r)
	if p == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hostrix", error="invalid_token"`)
		writeProblem(w, status, "unauthenticated", "Authentication required", msg, nil)
		return
	}
	if rt.kind == KindUser && p.User.Role != "user" {
		writeProblem(w, 403, "wrong_port", "Forbidden", "administrators and resellers must use the admin port", nil)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProblem(w, 405, "method_not_allowed", "Method not allowed", "send JSON-RPC messages with POST", nil)
		return
	}
	var req rpcRequest
	body, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" {
		writeJSON(w, 400, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "one JSON-RPC 2.0 message expected"}})
		return
	}
	if len(req.ID) == 0 { // notification (or a reply to us): nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	out := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		v := params.ProtocolVersion
		if !slices.Contains(mcpVersions, v) {
			v = mcpVersions[0]
		}
		out.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "hostrix", "version": version.Version},
			"instructions": fmt.Sprintf("Hosting control panel. You act as %q (role %s) with the rights of the API token. "+
				"Use whoami to see the account and plan. Ask the user before deleting or suspending anything.", p.User.Username, p.User.Role),
		}
	case "ping":
		out.Result = map[string]any{}
	case "tools/list":
		list := []map[string]any{}
		for _, t := range mcpTools {
			if t.offered(p) {
				list = append(list, t.describe(p))
			}
		}
		out.Result = map[string]any{"tools": list}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		dec := json.NewDecoder(bytes.NewReader(req.Params))
		dec.UseNumber()
		if err := dec.Decode(&params); err != nil {
			out.Error = &rpcError{-32602, "invalid parameters"}
			break
		}
		i := slices.IndexFunc(mcpTools, func(t mcpTool) bool { return t.name == params.Name })
		if i < 0 || !mcpTools[i].offered(p) {
			out.Error = &rpcError{-32602, "unknown tool, or not permitted for this token: " + params.Name}
			break
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(backupTimeout + 10*time.Second))
		text, failed := rt.runTool(r, p, mcpTools[i], params.Arguments)
		out.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": failed}
	default:
		out.Error = &rpcError{-32601, "method not found"}
	}
	writeJSON(w, 200, out)
}

// ---- running a tool ----

type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *recorder) Header() http.Header { return c.header }
func (c *recorder) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
}
func (c *recorder) Write(b []byte) (int, error) {
	c.WriteHeader(http.StatusOK)
	if room := maxToolText + 1 - c.body.Len(); room > 0 {
		c.body.Write(b[:min(room, len(b))])
	}
	return len(b), nil
}

func (rt *router) runTool(r *http.Request, p *principal, t mcpTool, args map[string]any) (text string, failed bool) {
	method, target, body, err := t.request(p, args)
	if err != nil {
		return err.Error(), true
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "invalid arguments", true
		}
		rd = bytes.NewReader(b)
	}
	in, err := http.NewRequestWithContext(r.Context(), method, "https://panel.invalid"+target.String(), rd) //nolint:gosec // G704: fixed placeholder host, served in process
	if err != nil {
		return "invalid request", true
	}
	in.Host, in.RemoteAddr = r.Host, r.RemoteAddr
	in.Header.Set("Authorization", r.Header.Get("Authorization"))
	in.Header.Set("User-Agent", "mcp")
	if body != nil {
		in.Header.Set("Content-Type", "application/json")
	}
	rec := &recorder{header: http.Header{}}
	rt.mux.ServeHTTP(rec, in)
	rec.WriteHeader(http.StatusOK)
	text = strings.TrimSpace(rec.body.String())
	if len(text) > maxToolText {
		text = text[:maxToolText] + "\n[truncated]"
	}
	if text == "" {
		text = "HTTP " + strconv.Itoa(rec.status)
	}
	return text, rec.status < 200 || rec.status >= 300
}

// request turns the arguments of a tool into an API request.
func (t mcpTool) request(p *principal, args map[string]any) (method string, target *url.URL, body map[string]any, err error) {
	if t.path == "" {
		return genericRequest(args)
	}
	method, route := t.method, t.path
	q := url.Values{}
	if method != http.MethodGet && method != http.MethodDelete {
		body = map[string]any{}
	}
	for _, a := range t.params(p) {
		v, ok := args[a.name]
		if !ok && a.self {
			v, ok = p.User.ID, true
		}
		if !ok || v == nil {
			if a.required {
				return "", nil, nil, fmt.Errorf("argument %q is required", a.name)
			}
			continue
		}
		switch a.in {
		case inPath:
			s := fmt.Sprint(v)
			if a.kind == "integer" {
				if n, err := strconv.ParseInt(s, 10, 64); err != nil || n <= 0 {
					return "", nil, nil, fmt.Errorf("argument %q must be a positive number", a.name)
				}
			} else if !slices.Contains(a.enum, s) {
				return "", nil, nil, fmt.Errorf("argument %q must be one of %s", a.name, strings.Join(a.enum, ", "))
			}
			route = strings.Replace(route, "{"+a.name+"}", s, 1)
		case inQuery:
			q.Set(a.name, fmt.Sprint(v))
		default:
			body[a.name] = v
		}
	}
	return method, &url.URL{Path: route, RawQuery: q.Encode()}, body, nil
}

// genericRequest reaches the endpoints that have no tool of their own.
func genericRequest(args map[string]any) (string, *url.URL, map[string]any, error) {
	method, _ := args["method"].(string)
	if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method) {
		return "", nil, nil, fmt.Errorf(`argument "method" must be GET, POST, PUT, PATCH or DELETE`)
	}
	p, _ := args["path"].(string)
	if !strings.HasPrefix(p, "/api/v1/") || path.Clean(p) != p || strings.ContainsAny(p, "?#%\\") {
		return "", nil, nil, fmt.Errorf(`argument "path" must be a plain path below /api/v1/ (put parameters in "query")`)
	}
	if (strings.HasPrefix(p, "/api/v1/auth/") && p != "/api/v1/auth/me") || strings.HasPrefix(p, "/api/v1/hooks/") {
		return "", nil, nil, fmt.Errorf("sign-in, token and webhook endpoints are not available here")
	}
	q := url.Values{}
	if m, ok := args["query"].(map[string]any); ok {
		for k, v := range m {
			q.Set(k, fmt.Sprint(v))
		}
	}
	body, _ := args["body"].(map[string]any)
	return method, &url.URL{Path: p, RawQuery: q.Encode()}, body, nil
}
