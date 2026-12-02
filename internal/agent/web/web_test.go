package web

import (
	"errors"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

var testEnv = Env{HomeBase: "/home", VhostDir: "/etc/nginx/hostrix.d", CertDir: "/etc/hostrix/certs", HtpasswdDir: "/etc/hostrix/htpasswd",
	LogDir: "/var/log/hostrix-web", AcmeWebroot: "/var/lib/hostrix/acme-webroot", WebUser: "www-data",
	PHPSock: func(v string, uid int64) string { return "/run/php/hx-u" + itoa(uid) + "-" + v + ".sock" }}

func itoa(i int64) string {
	return strings.TrimSpace(strings.Replace(strings.Repeat(" ", 0)+fmtInt(i), " ", "", -1))
}
func fmtInt(i int64) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}

func baseSpec() proto.DomainSpec {
	return proto.DomainSpec{Owner: proto.Owner{Username: "alice", UID: 10000, GID: 10000}, Name: "example.com", IncludeWWW: true,
		DocRoot: "public_html", WWWMode: "none"}
}

func TestStaticSiteRender(t *testing.T) {
	s := baseSpec()
	out, err := RenderVhost(testEnv, &s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# hostrix-owner: 10000", "# hostrix-domain: example.com",
		"listen 80;", "listen [::]:80;", "server_name example.com www.example.com;",
		"root /home/alice/public_html;", "disable_symlinks if_not_owner from=$document_root;",
		"location ^~ /.well-known/acme-challenge/", "try_files $uri $uri/ =404;", `location ~ /\.(?!well-known/) { deny all; }`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, bad := range []string{"fastcgi_pass", "ssl_certificate", "listen 443"} {
		if strings.Contains(out, bad) {
			t.Errorf("static HTTP site must not contain %q", bad)
		}
	}
}

func TestPHPSiteWithSettings(t *testing.T) {
	s := baseSpec()
	s.PHPVersion, s.PoolMaxChildren = "8.3", 8
	s.PHPSettings = map[string]string{"upload_max_filesize": "64M", "memory_limit": "256M"}
	out, err := RenderVhost(testEnv, &s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fastcgi_pass unix:/run/php/hx-u10000-8.3.sock;", `fastcgi_param PHP_VALUE "memory_limit=256M\nupload_max_filesize=64M";`,
		"try_files $uri $uri/ /index.php?$args;", "location ~ \\.php$ {"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHTTPSForceAndWWWModes(t *testing.T) {
	s := baseSpec()
	s.SSL, s.ForceHTTPS = true, true
	out, _ := RenderVhost(testEnv, &s)
	for _, want := range []string{"listen 443 ssl http2;", "ssl_certificate /etc/hostrix/certs/example.com/fullchain.pem;",
		"ssl_certificate_key /etc/hostrix/certs/example.com/privkey.pem;", "return 301 https://$host$request_uri;"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "root /home/alice/public_html;") != 1 {
		t.Error("with force_https the port-80 server must only redirect (content served once, on 443)")
	}

	s = baseSpec()
	s.WWWMode = "add_www"
	out, _ = RenderVhost(testEnv, &s)
	if !strings.Contains(out, "server_name www.example.com;") || !strings.Contains(out, "server_name example.com;") ||
		!strings.Contains(out, "return 301 $scheme://www.$host$request_uri;") {
		t.Errorf("add_www:\n%s", out)
	}
	s.WWWMode = "strip_www"
	out, _ = RenderVhost(testEnv, &s)
	if !strings.Contains(out, "server_name www.example.com;") || !strings.Contains(out, "return 301 $scheme://$1$request_uri;") {
		t.Errorf("strip_www:\n%s", out)
	}
	// subdomains (IncludeWWW=false) never get www variants even if a mode is stored
	s = baseSpec()
	s.Name, s.IncludeWWW, s.WWWMode = "blog.example.com", false, "add_www"
	out, _ = RenderVhost(testEnv, &s)
	if strings.Contains(out, "www.") || !strings.Contains(out, "server_name blog.example.com;") {
		t.Errorf("subdomain:\n%s", out)
	}
}

func TestAliasesRedirectsErrorPagesHotlinkProtected(t *testing.T) {
	s := baseSpec()
	s.Aliases = []string{"example.org"}
	s.Redirects = []proto.Redirect{{Path: "/", Target: "https://new.example.net", Code: 301, KeepPath: true}, {Path: "/old", Target: "https://example.net/new", Code: 302}}
	s.ErrorPages = []proto.ErrorPage{{Code: 404, Path: "errors/404.html"}}
	s.Hotlink = &proto.Hotlink{Allowed: []string{"partner.com"}, Extensions: []string{"png", "jpg"}}
	hash := "$2a$10$" + strings.Repeat("a", 53)
	s.ProtectedDirs = []proto.ProtectedDir{{Path: "admin", Realm: "Staff area", Users: []proto.HtUser{{Name: "bob", Hash: hash}}}}
	s.PHPVersion, s.PoolMaxChildren = "8.3", 4
	out, err := RenderVhost(testEnv, &s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"server_name example.com www.example.com example.org www.example.org;",
		`return 301 "https://new.example.net$request_uri";`, "if ($uri !~ ^/\\.well-known/acme-challenge/)",
		"location ^~ /old {", `return 302 "https://example.net/new";`,
		"error_page 404 /errors/404.html;", "location = /errors/404.html { internal; }",
		`location ~* \.(jpg|png)$ {`, "valid_referers none blocked server_names partner.com;",
		`auth_basic "Staff area";`, "auth_basic_user_file /etc/hostrix/htpasswd/example.com/0.htpasswd;", "location ^~ /admin/ {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// protected dir must carry its own PHP handler (prefix location stops regex matching)
	adminIdx := strings.Index(out, "location ^~ /admin/")
	if !strings.Contains(out[adminIdx:adminIdx+600], "fastcgi_pass") {
		t.Error("protected directory lost its PHP handler")
	}
}

func TestSuspended(t *testing.T) {
	s := baseSpec()
	s.Suspended, s.SSL = true, true
	s.PHPVersion, s.PoolMaxChildren = "8.3", 4
	out, _ := RenderVhost(testEnv, &s)
	if strings.Contains(out, "root /home") || strings.Contains(out, "fastcgi_pass") {
		t.Errorf("suspended vhost must not serve content:\n%s", out)
	}
	if strings.Count(out, `return 503 "This account has been suspended.";`) != 2 {
		t.Errorf("both :80 and :443 must answer 503:\n%s", out)
	}
}

func TestPoolRender(t *testing.T) {
	out, err := RenderPool(testEnv, proto.Owner{Username: "alice", UID: 10000, GID: 10000}, "8.3", 6)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[u10000]", "user = alice", "group = alice", "listen = /run/php/hx-u10000-8.3.sock", "listen.owner = www-data",
		"pm.max_children = 6", "pm = ondemand", "open_basedir] = /home/alice/:", "upload_tmp_dir] = /home/alice/tmp", "disable_functions] = exec,"} {
		if !strings.Contains(out, want) {
			t.Errorf("pool missing %q:\n%s", want, out)
		}
	}
	if _, err := RenderPool(testEnv, proto.Owner{Username: "alice", UID: 1}, "8.3;x", 6); err == nil {
		t.Error("bad version accepted")
	}
}

func isInvalid(err error) bool { return err != nil && errors.Is(err, validate.ErrInvalid) }

func TestValidateSpecRejectsInjection(t *testing.T) {
	mut := func(f func(*proto.DomainSpec)) proto.DomainSpec { s := baseSpec(); f(&s); return s }
	hash := "$2a$10$" + strings.Repeat("a", 53)
	cases := map[string]proto.DomainSpec{
		"domain with newline":     mut(func(s *proto.DomainSpec) { s.Name = "a.com\nserver{" }),
		"domain with semicolon":   mut(func(s *proto.DomainSpec) { s.Name = "a.com;" }),
		"alias injection":         mut(func(s *proto.DomainSpec) { s.Aliases = []string{"x.com } server { listen 1;"} }),
		"duplicate alias":         mut(func(s *proto.DomainSpec) { s.Aliases = []string{"a.com", "a.com"} }),
		"docroot traversal":       mut(func(s *proto.DomainSpec) { s.DocRoot = "../etc" }),
		"docroot absolute":        mut(func(s *proto.DomainSpec) { s.DocRoot = "/etc" }),
		"docroot space":           mut(func(s *proto.DomainSpec) { s.DocRoot = "my site" }),
		"docroot semicolon":       mut(func(s *proto.DomainSpec) { s.DocRoot = "a;b" }),
		"docroot dollar":          mut(func(s *proto.DomainSpec) { s.DocRoot = "a$uri" }),
		"docroot brace":           mut(func(s *proto.DomainSpec) { s.DocRoot = "a{b" }),
		"php version":             mut(func(s *proto.DomainSpec) { s.PHPVersion, s.PoolMaxChildren = "8.3; rm", 3 }),
		"php setting unknown key": mut(func(s *proto.DomainSpec) { s.PHPSettings = map[string]string{"auto_prepend_file": "/x"} }),
		"php open_basedir":        mut(func(s *proto.DomainSpec) { s.PHPSettings = map[string]string{"open_basedir": "/"} }),
		"php value injection":     mut(func(s *proto.DomainSpec) { s.PHPSettings = map[string]string{"memory_limit": "1M\"; evil"} }),
		"php value newline":       mut(func(s *proto.DomainSpec) { s.PHPSettings = map[string]string{"memory_limit": "1M\nopen_basedir=/"} }),
		"pool children zero":      mut(func(s *proto.DomainSpec) { s.PHPVersion, s.PoolMaxChildren = "8.3", 0 }),
		"www mode":                mut(func(s *proto.DomainSpec) { s.WWWMode = "evil" }),
		"force https without ssl": mut(func(s *proto.DomainSpec) { s.ForceHTTPS = true }),
		"redirect var injection": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/", Target: "https://x.com/$host", Code: 301}}
		}),
		"redirect quote": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/", Target: `https://x.com/"; evil`, Code: 301}}
		}),
		"redirect scheme": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/", Target: "javascript:alert(1)", Code: 301}}
		}),
		"redirect newline": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/", Target: "https://x.com/\nlisten", Code: 301}}
		}),
		"redirect code": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/", Target: "https://x.com", Code: 200}}
		}),
		"redirect path regex": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/a b", Target: "https://x.com", Code: 301}}
		}),
		"redirect path brace": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/a{", Target: "https://x.com", Code: 301}}
		}),
		"redirect dup": mut(func(s *proto.DomainSpec) {
			s.Redirects = []proto.Redirect{{Path: "/a", Target: "https://x.com", Code: 301}, {Path: "/a", Target: "https://y.com", Code: 301}}
		}),
		"error page code":    mut(func(s *proto.DomainSpec) { s.ErrorPages = []proto.ErrorPage{{Code: 200, Path: "a.html"}} }),
		"error page path":    mut(func(s *proto.DomainSpec) { s.ErrorPages = []proto.ErrorPage{{Code: 404, Path: "../../etc/passwd"}} }),
		"hotlink php":        mut(func(s *proto.DomainSpec) { s.Hotlink = &proto.Hotlink{Extensions: []string{"php"}} }),
		"hotlink empty exts": mut(func(s *proto.DomainSpec) { s.Hotlink = &proto.Hotlink{} }),
		"hotlink regex ext":  mut(func(s *proto.DomainSpec) { s.Hotlink = &proto.Hotlink{Extensions: []string{"a|b"}} }),
		"hotlink host": mut(func(s *proto.DomainSpec) {
			s.Hotlink = &proto.Hotlink{Extensions: []string{"png"}, Allowed: []string{"x y"}}
		}),
		"protected realm quote": mut(func(s *proto.DomainSpec) { s.ProtectedDirs = []proto.ProtectedDir{{Path: "a", Realm: `x"; evil`}} }),
		"protected path":        mut(func(s *proto.DomainSpec) { s.ProtectedDirs = []proto.ProtectedDir{{Path: "../x", Realm: "r"}} }),
		"protected user name": mut(func(s *proto.DomainSpec) {
			s.ProtectedDirs = []proto.ProtectedDir{{Path: "a", Realm: "r", Users: []proto.HtUser{{Name: "a:b", Hash: hash}}}}
		}),
		"protected plaintext hash": mut(func(s *proto.DomainSpec) {
			s.ProtectedDirs = []proto.ProtectedDir{{Path: "a", Realm: "r", Users: []proto.HtUser{{Name: "bob", Hash: "secret"}}}}
		}),
		"protected newline hash": mut(func(s *proto.DomainSpec) {
			s.ProtectedDirs = []proto.ProtectedDir{{Path: "a", Realm: "r", Users: []proto.HtUser{{Name: "bob", Hash: hash + "\nroot:x"}}}}
		}),
	}
	for name, s := range cases {
		s := s
		if err := ValidateSpec(&s); !isInvalid(err) {
			t.Errorf("%s: accepted (err=%v)", name, err)
		}
		if _, err := RenderVhost(testEnv, &s); err == nil {
			t.Errorf("%s: rendered despite invalid spec", name)
		}
	}
	good := baseSpec()
	if err := ValidateSpec(&good); err != nil {
		t.Errorf("baseline spec rejected: %v", err)
	}
}

func TestPHPValueDeterministic(t *testing.T) {
	a := PHPValue(map[string]string{"b": "2", "a": "1", "c": "3"})
	if a != `a=1\nb=2\nc=3` {
		t.Errorf("%q", a)
	}
	if len(PHPSettingKeys()) < 10 {
		t.Error("expected editable keys")
	}
}

func TestBaseConf(t *testing.T) {
	out, err := RenderBaseConf("/etc/nginx/hostrix.d", "/var/lib/hostrix/acme-webroot")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"include /etc/nginx/hostrix.d/*.conf;", "ssl_reject_handshake on;", "return 444;", "root /var/lib/hostrix/acme-webroot;", "server_tokens off;"} {
		if !strings.Contains(out, want) {
			t.Errorf("base conf missing %q", want)
		}
	}
}

func TestNodeProxyRender(t *testing.T) {
	s := baseSpec()
	s.PHPVersion, s.PoolMaxChildren, s.ProxyPort = "8.3", 8, 20007
	out, err := RenderVhost(testEnv, &s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"proxy_pass http://127.0.0.1:20007;", "proxy_set_header Host $host;", "location ^~ /.well-known/acme-challenge/"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "fastcgi_pass") || strings.Contains(out, "try_files $uri $uri/") {
		t.Errorf("a proxied site must not serve files or PHP:\n%s", out)
	}
	s.ProxyPort = 3306
	if _, err := RenderVhost(testEnv, &s); !isInvalid(err) {
		t.Errorf("a port outside the application range was accepted: %v", err)
	}
}
