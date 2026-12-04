#!/usr/bin/env python3
"""Drives the real panel API inside the test container and verifies the real system effects:
Linux users, cgroups, nginx vhosts, per-tenant PHP-FPM, TLS, redirects, protected dirs, hotlink
protection, suspension and the file manager (running as the tenant uid)."""
import hashlib, http.cookiejar, json, os, pwd, ssl, subprocess, sys, time, urllib.error, urllib.request

CA = "/etc/hostrix/tls/panel.crt"  # pinned self-signed panel cert; TLS verification stays ON for the panel client


class Client:
    def __init__(self, port):
        self.base = f"https://127.0.0.1:{port}"
        ctx = ssl.create_default_context(cafile=CA)
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                                  urllib.request.HTTPSHandler(context=ctx))
        self.csrf = ""

    def raw(self, method, path, data=None, ctype=None, expect=None):
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if ctype:
            req.add_header("Content-Type", ctype)
        if method != "GET":
            req.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.opener.open(req, timeout=120) as r:
                status, body, headers = r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            status, body, headers = e.code, e.read(), dict(e.headers)
        if expect is not None and status != expect:
            sys.exit(f"{method} {path}: expected {expect}, got {status}: {body[:400]!r}")
        return status, body, headers

    def call(self, method, path, body=None, expect=None):
        data = json.dumps(body).encode() if body is not None else None
        status, raw, _ = self.raw(method, path, data, "application/json" if body is not None else None, expect)
        if method != "GET" and status < 300:
            time.sleep(0.4)  # nginx reload is graceful: old workers finish in-flight requests for a moment
        return status, (json.loads(raw) if raw else {})

    def login(self, user, password):
        st, out = self.call("POST", "/api/v1/auth/login", {"username": user, "password": password}, 200)
        self.csrf = out["csrf_token"]
        return out


def check(cond, msg):
    if not cond:
        sys.exit("CHECK FAILED: " + msg)
    print("   ok:", msg)


def sh(*cmd, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, **kw)


def curl(host, path="/", scheme="http", headers=(), user=None, method="GET", cacert=None):
    port = 443 if scheme == "https" else 80
    cmd = ["curl", "-sS", "-o", "/tmp/hx_body", "-D", "/tmp/hx_hdr", "-w", "%{http_code}", "--max-time", "20",
           "--resolve", f"{host}:{port}:127.0.0.1", "-X", method]
    cmd += ["--cacert", cacert] if cacert else ["-k"]  # test client only: the site certificate is self-signed
    for h in headers:
        cmd += ["-H", h]
    if user:
        cmd += ["-u", user]
    cmd.append(f"{scheme}://{host}{path}")
    r = sh(*cmd)
    code = int(r.stdout.strip() or 0)
    body = open("/tmp/hx_body", "rb").read().decode("utf-8", "replace")
    hdr = {}
    for line in open("/tmp/hx_hdr", errors="replace").read().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            hdr[k.strip().lower()] = v.strip()
    return code, body, hdr


def upload(c, path, data, chunk=300 * 1024):
    uid = "up" + hashlib.sha1(path.encode() + str(time.time()).encode()).hexdigest()[:12]
    off = 0
    while True:
        part = data[off:off + chunk]
        final = off + len(part) >= len(data)
        c.raw("POST", f"/api/v1/files/upload?path={path}&upload_id={uid}&offset={off}&final={'true' if final else 'false'}&overwrite=true",
              part, "application/octet-stream", 200)
        off += len(part)
        if final:
            break


# ------------------------------------------------------------------------------------------------
admin = Client(2087)
out = admin.login("admin", os.environ["HX_PASS"])
check(out["user"]["role"] == "admin", "admin login")
admin.call("POST", "/api/v1/auth/login", {"username": "admin", "password": "wrong-password-123"}, 401)

# --- ACME / panel settings (optional: used by the Pebble test when HX_ACME_DIR is set) ---
if os.environ.get("HX_ACME_DIR"):
    admin.call("PUT", "/api/v1/server/settings", {"settings": {"acme.email": "ops@example.test", "acme.directory_url": os.environ["HX_ACME_DIR"],
                                                                "acme.ca_file": os.environ.get("HX_ACME_CA", "")}}, 200)

admin.call("PUT", "/api/v1/server/settings", {"settings": {"dns.enabled": "1", "dns.ip": os.environ.get("HX_IP", "127.0.0.1"), "dns.ns1": "ns1.panel.test",
                                                            "dns.hostmaster": "hostmaster@panel.test"}}, 200)
_, pk = admin.call("POST", "/api/v1/packages", {"name": "IT", "disk_mb": 512, "memory_mb": 256, "cpu_percent": 50, "max_processes": 150,
                                                "max_domains": 2, "max_subdomains": 3, "max_aliases": 2, "php_max_children": 6}, 201)
pid = pk["package"]["id"]

_, acc = admin.call("POST", "/api/v1/accounts", {"username": "itest", "email": "it@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "example.test"}, 201)
aid = acc["account"]["id"]
check(acc["account"]["uid"] == 10000, "first hosting account gets uid 10000")
pw = pwd.getpwnam("itest")
check(pw.pw_uid == 10000 and pw.pw_dir == "/home/itest" and pw.pw_shell == "/usr/sbin/nologin", "linux user created")
# the primary domain is made with the account, so the web server already has its traverse ACL (which shows in the group bits)
check((os.stat("/home/itest").st_mode & 0o707) == 0o700 and sh("bash", "-c", "getfacl -p /home/itest | grep -q '^group::---' && getfacl -p /home/itest | grep -q '^other::---'").returncode == 0, "home is closed to the group and everyone else")
conf = open("/etc/systemd/system/user-10000.slice.d/50-hostrix.conf").read()
check("MemoryMax=256M" in conf and "CPUQuota=50%" in conf, "cgroup drop-in rendered from package")

_, acc2 = admin.call("POST", "/api/v1/accounts", {"username": "other", "email": "o@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "other.test"}, 201)
check(acc2["account"]["uid"] == 10001, "second account gets uid 10001")
with open("/home/other/domains/secret.txt", "w") as f:
    f.write("OTHER TENANT SECRET")
os.chown("/home/other/domains/secret.txt", 10001, 10001)

admin.call("POST", "/api/v1/accounts", {"username": "itest", "email": "x@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "dup.test"}, 409)
admin.call("POST", "/api/v1/accounts", {"username": "root", "email": "x@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "root.test"}, 422)
admin.call("POST", "/api/v1/accounts", {"username": "a;id", "email": "x@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "bad.test"}, 422)

user = Client(2083)
user.login("itest", "longenoughpassword")
check(True, "customer login on user port")
user2 = Client(2083)
user2.login("other", "longenoughpassword")

# ------------------------------------------------------------------------------------------------
print("== domains, nginx, PHP-FPM")
_, vers = user.call("GET", "/api/v1/php/versions", None, 200)
check(len(vers["versions"]) >= 1, f"PHP versions detected: {vers['versions']}")
php = vers["default"]

dom = acc["domain"]  # made together with the account
did = dom["id"]
check(dom["status"] == "active" and dom["certificate"]["type"] == "selfsigned", "domain created, active, with a self-signed certificate")
check(os.path.exists("/etc/nginx/hostrix.d/example.test.conf"), "vhost file written")
check(os.path.exists(f"/etc/php/{php}/fpm/pool.d/hostrix-u10000.conf"), "per-account PHP-FPM pool written")
check(sh("nginx", "-t").returncode == 0, "nginx -t passes")
check(sh("bash", "-c", f"getfacl -p /home/itest | grep -q 'user:www-data:--x'").returncode == 0, "web server has traverse-only ACL on the home")
check((os.stat("/home/itest").st_mode & 0o007) == 0 and sh("bash", "-c", "getfacl -p /home/itest | grep -q '^other::---'").returncode == 0, "home stays closed to everyone else (other::--- and no group access beyond the owner)")

# cross-tenant isolation at the API
user2.call("GET", f"/api/v1/domains/{did}", None, 404)
user2.call("DELETE", f"/api/v1/domains/{did}", None, 404)
user2.call("POST", "/api/v1/domains", {"name": "example.test", "type": "addon"}, 409)

# static content through the file manager (runs as uid 10000 in the helper)
upload(user, "domains/example.test/public_html/index.html", b"<h1>hello from itest</h1>\n")
st = os.stat("/home/itest/domains/example.test/public_html/index.html")
check(st.st_uid == 10000 and (st.st_mode & 0o007) == 0 and sh("bash", "-c", "getfacl -p /home/itest/domains/example.test/public_html/index.html | grep -q 'user:www-data:r'").returncode == 0, "uploaded file is owned by the tenant, closed to others, readable by nginx through the ACL")
code, body, hdr = curl("example.test", "/", headers=["Accept: text/html"])
check(code == 200 and "hello from itest" in body, "HTTP site served by nginx")
code, body, _ = curl("example.test", "/", scheme="https")
check(code == 200 and "hello from itest" in body, "HTTPS (self-signed) works immediately")
code, _, _ = curl("unknown.invalid", "/")
check(code in (0, 444), f"unknown Host never reaches a tenant (code {code})")

# PHP runs as the tenant with open_basedir + per-domain settings
user.call("PUT", f"/api/v1/domains/{did}/php", {"settings": {"memory_limit": "192M", "upload_max_filesize": "32M"}}, 200)
upload(user, "domains/example.test/public_html/info.php", b"""<?php
echo "uid=", getmyuid(), " mem=", ini_get('memory_limit'), " upl=", ini_get('upload_max_filesize'), " basedir=", ini_get('open_basedir'), "\\n";
$r = @file_get_contents('/home/other/domains/secret.txt');
echo $r === false ? "cross-tenant-read=blocked" : "cross-tenant-read=LEAK:" . $r, "\\n";
$e = @file_get_contents('/etc/passwd');
echo $e === false ? "etc-read=blocked" : "etc-read=LEAK", "\\n";
echo function_exists('shell_exec') ? "shell_exec=available" : "shell_exec=disabled", "\\n";
""")
code, body, _ = curl("example.test", "/info.php")
print("   php output:", body.strip().replace("\n", " | "))
check(code == 200 and "uid=10000" in body, "PHP-FPM worker runs as the tenant's uid")
check("mem=192M" in body and "upl=32M" in body, "per-domain PHP settings applied (PHP_VALUE)")
check("/home/itest/" in body, "open_basedir confined to the home")
check("cross-tenant-read=blocked" in body, "PHP cannot read another tenant's files")
check("etc-read=blocked" in body, "PHP cannot read /etc/passwd (open_basedir)")
check("shell_exec=disabled" in body, "dangerous PHP functions disabled")

# nginx symlink protection: a link to a root-owned file is refused
os.symlink("/etc/passwd", "/home/itest/domains/example.test/public_html/leak.txt")
os.lchown("/home/itest/domains/example.test/public_html/leak.txt", 10000, 10000)
code, body, _ = curl("example.test", "/leak.txt")
check(code in (403, 404) and "root:" not in body, f"nginx refuses symlinks to files the tenant does not own (HTTP {code})")
upload(user, "domains/example.test/public_html/.env", b"SECRET=1\n")
code, body, _ = curl("example.test", "/.env")
check(code in (403, 404) and "SECRET" not in body, "dotfiles are not served")

# redirects, www mode, force HTTPS
user.call("POST", f"/api/v1/domains/{did}/redirects", {"path": "/old", "target": "https://example.net/new", "code": 302}, 201)
code, _, hdr = curl("example.test", "/old")
check(code == 302 and hdr.get("location") == "https://example.net/new", f"path redirect (302) [got {code} {hdr.get('location')}]")
user.call("POST", f"/api/v1/domains/{did}/redirects", {"path": "/", "target": "https://example.net", "code": 301, "keep_path": True}, 201)
code, _, hdr = curl("example.test", "/anything?x=1")
check(code == 301 and hdr.get("location") == "https://example.net/anything?x=1", "whole-domain redirect keeps the request URI")
_, rl = user.call("GET", f"/api/v1/domains/{did}/redirects", None, 200)
for r in rl["redirects"]:
    if r["source_path"] == "/":
        user.call("DELETE", f"/api/v1/domains/{did}/redirects/{r['id']}", None, 204)
code, body, _ = curl("example.test", "/")
check(code == 200, "whole-domain redirect removed")

user.call("PATCH", f"/api/v1/domains/{did}", {"force_https": True}, 200)
code, _, hdr = curl("example.test", "/index.html")
check(code == 301 and hdr.get("location", "").startswith("https://example.test"), "force HTTPS redirects port 80")
code, _, _ = curl("example.test", "/.well-known/acme-challenge/probe")
check(code == 404, "ACME challenge path is served (404 for unknown token), not redirected")
code, body, _ = curl("example.test", "/", scheme="https")
check(code == 200, "HTTPS still serves content")

user.call("PATCH", f"/api/v1/domains/{did}", {"www_mode": "add_www"}, 200)
code, _, hdr = curl("example.test", "/x", scheme="https")
check(code == 301 and hdr.get("location") == "https://www.example.test/x", "add_www redirect")
user.call("PATCH", f"/api/v1/domains/{did}", {"www_mode": "strip_www"}, 200)
code, _, hdr = curl("www.example.test", "/x", scheme="https")
check(code == 301 and hdr.get("location") == "https://example.test/x", "strip_www redirect")
user.call("PATCH", f"/api/v1/domains/{did}", {"www_mode": "none", "force_https": False}, 200)

# custom error page, hotlink protection, protected directory
user.call("POST", "/api/v1/files/mkdir", {"path": "domains/example.test/public_html/errors", "parents": True}, 200)
upload(user, "domains/example.test/public_html/errors/404.html", b"<p>custom missing page</p>")
user.call("PUT", f"/api/v1/domains/{did}/error-pages", {"code": 404, "path": "errors/404.html"}, 200)
code, body, _ = curl("example.test", "/nope")
check(code == 404 and "custom missing page" in body, "custom 404 page")

upload(user, "domains/example.test/public_html/pic.png", b"\x89PNG\r\n\x1a\n" + b"0" * 64)
user.call("PATCH", f"/api/v1/domains/{did}", {"hotlink_enabled": True, "hotlink_allowed": ["partner.test"], "hotlink_extensions": ["png", "jpg"]}, 200)
code, _, _ = curl("example.test", "/pic.png", headers=["Referer: http://evil.test/page"])
check(code == 403, "hotlinking from a foreign site is blocked")
code, _, _ = curl("example.test", "/pic.png", headers=["Referer: http://partner.test/page"])
check(code == 200, "allowed referrer may hotlink")
code, _, _ = curl("example.test", "/pic.png")
check(code == 200, "no referrer is allowed")

user.call("POST", "/api/v1/files/mkdir", {"path": "domains/example.test/public_html/admin", "parents": True}, 200)
upload(user, "domains/example.test/public_html/admin/index.html", b"top secret admin")
_, pdr = user.call("POST", f"/api/v1/domains/{did}/protected-dirs", {"path": "admin", "realm": "Staff"}, 201)
user.call("POST", f"/api/v1/domains/{did}/protected-dirs/{pdr['id']}/users", {"username": "bob", "password": "correct-horse"}, 204)
code, _, hdr = curl("example.test", "/admin/")
check(code == 401 and "basic" in hdr.get("www-authenticate", "").lower(), "protected directory asks for credentials")
code, _, _ = curl("example.test", "/admin/", user="bob:wrong-password")
check(code == 401, "wrong password refused")
code, body, _ = curl("example.test", "/admin/", user="bob:correct-horse")
check(code == 200 and "top secret admin" in body, "correct password accepted")
ht = open("/etc/nginx/hostrix-auth/example.test/0.htpasswd").read()
check("correct-horse" not in ht and "$2" in ht, "htpasswd stores only a bcrypt hash")

# subdomain + alias
_, sub = user.call("POST", "/api/v1/domains", {"name": "blog.example.test", "type": "subdomain", "parent_id": did}, 201)
check(os.path.isdir("/home/itest/domains/blog.example.test/public_html"), "subdomain docroot created")
upload(user, "domains/blog.example.test/public_html/index.html", b"blog here")
code, body, _ = curl("blog.example.test", "/")
check(code == 200 and "blog here" in body, "subdomain served from its own docroot")
user.call("POST", "/api/v1/domains", {"name": "alias.test", "type": "alias", "parent_id": did}, 201)
code, body, _ = curl("alias.test", "/index.html")
check(code == 200 and "hello from itest" in body, "alias (parked) domain serves the parent's content")
user.call("POST", "/api/v1/domains", {"name": "third.test", "type": "addon"}, 201)
user.call("POST", "/api/v1/domains", {"name": "fourth.test", "type": "addon"}, 403)  # max_domains = 2

# ------------------------------------------------------------------------------------------------
print("== Let's Encrypt (ACME HTTP-01)")
if os.environ.get("HX_ACME_DIR"):
    ca = os.environ.get("HX_ACME_CA")
    st, out = user.call("POST", f"/api/v1/domains/{did}/certificate/issue", None)
    check(st == 200, f"certificate issued via ACME ({st}: {out if st != 200 else 'ok'})")
    cert = out["domain"]["certificate"]
    check(cert["type"] == "letsencrypt" and "www.example.test" in cert["sans"] and "alias.test" in cert["sans"], "certificate covers www and aliases")
    r = sh("bash", "-c", "echo | openssl s_client -connect 127.0.0.1:443 -servername example.test 2>/dev/null | openssl x509 -noout -issuer")
    print("   served issuer:", r.stdout.strip())
    check("Pebble" in r.stdout or "pebble" in r.stdout.lower(), "nginx now serves the ACME-issued certificate")
    check(os.stat("/etc/hostrix/certs/example.test/privkey.pem").st_mode & 0o777 == 0o600, "private key is root-only 0600")
    st, out = user.call("POST", f"/api/v1/domains/{did}/certificate/issue", {"wildcard": True})
    check(st == 200, f"wildcard certificate issued via DNS-01 through our own PowerDNS ({st}: {out if st != 200 else 'ok'})")
    cert = out["domain"]["certificate"]
    check("*.example.test" in cert["sans"], "wildcard SAN present")
    r = sh("bash", "-c", "echo | openssl s_client -connect 127.0.0.1:443 -servername example.test 2>/dev/null | openssl x509 -noout -ext subjectAltName")
    check("*.example.test" in r.stdout and "example.test" in r.stdout, "nginx serves the wildcard certificate")
else:
    print("   (skipped: no ACME test server configured)")

# custom certificate upload: mismatched key rejected, valid pair accepted
r = sh("bash", "-c", "openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 30 -subj /CN=third.test -addext subjectAltName=DNS:third.test 2>/dev/null")
_, third = user.call("GET", "/api/v1/domains", None, 200)
tid = [x["id"] for x in third["domains"] if x["name"] == "third.test"][0]
crt, key = open("/tmp/c.pem").read(), open("/tmp/k.pem").read()
sh("bash", "-c", "openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k2.pem -out /tmp/c2.pem -days 30 -subj /CN=zzz 2>/dev/null")
user.call("POST", f"/api/v1/domains/{tid}/certificate/upload", {"cert_pem": crt, "key_pem": open("/tmp/k2.pem").read()}, 422)
user.call("POST", f"/api/v1/domains/{tid}/certificate/upload", {"cert_pem": crt, "key_pem": key}, 200)
r = sh("bash", "-c", "echo | openssl s_client -connect 127.0.0.1:443 -servername third.test 2>/dev/null | openssl x509 -noout -subject")
check("third.test" in r.stdout, "uploaded custom certificate is served")

# ------------------------------------------------------------------------------------------------
print("== file manager (helper process runs as the tenant)")
_, ls = user.call("GET", "/api/v1/files/list?path=domains/example.test/public_html", None, 200)
names = [e["name"] for e in ls["entries"]]
check("index.html" in names and "admin" in names, "directory listing")

big = os.urandom(1_300_000)
upload(user, "tmp/big.bin", big)
status, dl, hdr = user.raw("GET", "/api/v1/files/download?path=tmp/big.bin")
check(hashlib.sha256(dl).digest() == hashlib.sha256(big).digest() and int(hdr["Content-Length"]) == len(big), "multi-chunk upload + streamed download are byte-identical")
check(os.stat("/home/itest/tmp/big.bin").st_uid == 10000, "big file owned by the tenant")

_, c = user.call("GET", "/api/v1/files/content?path=domains/example.test/public_html/index.html", None, 200)
check("hello from itest" in c["content"], "editor read")
user.call("PUT", "/api/v1/files/content", {"path": "domains/example.test/public_html/index.html", "content": "<h1>edited</h1>\n"}, 200)
code, body, _ = curl("example.test", "/index.html")
check("edited" in body, "editor save is live immediately")
os.chmod("/home/itest/domains/example.test/public_html/index.html", 0o600)
os.chown("/home/itest/domains/example.test/public_html/index.html", 10000, 10000)
user.call("PUT", "/api/v1/files/content", {"path": "domains/example.test/public_html/index.html", "content": "<h1>edited2</h1>\n"}, 200)
check(oct(os.stat("/home/itest/domains/example.test/public_html/index.html").st_mode & 0o777) == "0o600", "saving preserves the existing file mode")
user.call("POST", "/api/v1/files/chmod", {"path": "domains/example.test/public_html/index.html", "mode": "0644"}, 200)
user.call("POST", "/api/v1/files/chmod", {"path": "domains/example.test/public_html/index.html", "mode": "4755"}, 422)

user.call("POST", "/api/v1/files/archive", {"paths": ["domains/example.test/public_html/admin"], "dest": "tmp/admin.zip", "format": "zip"}, 200)
user.call("POST", "/api/v1/files/archive", {"paths": ["domains/example.test/public_html/admin"], "dest": "tmp/admin.tgz", "format": "tar.gz"}, 200)
user.call("POST", "/api/v1/files/extract", {"path": "tmp/admin.zip", "dest": "tmp/out-zip"}, 200)
user.call("POST", "/api/v1/files/extract", {"path": "tmp/admin.tgz", "dest": "tmp/out-tgz"}, 200)
check(open("/home/itest/tmp/out-zip/admin/index.html").read() == "top secret admin", "zip archive/extract round trip")
check(open("/home/itest/tmp/out-tgz/admin/index.html").read() == "top secret admin", "tar.gz archive/extract round trip")

user.call("POST", "/api/v1/files/delete", {"paths": ["tmp/out-zip"]}, 200)
check(not os.path.exists("/home/itest/tmp/out-zip"), "delete moves to trash")
_, tr = user.call("GET", "/api/v1/files/trash", None, 200)
check(len(tr["items"]) == 1 and tr["items"][0]["original"] == "tmp/out-zip", "trash lists the item")
user.call("POST", "/api/v1/files/trash/restore", {"id": tr["items"][0]["id"]}, 200)
check(os.path.exists("/home/itest/tmp/out-zip/admin/index.html"), "restore from trash")
user.call("POST", "/api/v1/files/delete", {"paths": ["tmp/out-zip", "tmp/out-tgz"], "permanent": True}, 200)
_, se = user.call("GET", "/api/v1/files/search?path=.&q=admin", None, 200)
check(any("admin" in p for p in se["paths"]), "search")
_, us = user.call("GET", "/api/v1/files/usage?path=.", None, 200)
check(us["bytes"] > 1_300_000, "usage")

# --- the jail: traversal, symlink escape, other tenants ---
for p in ["../other/domains/secret.txt", "domains/../../other/domains/secret.txt", "/etc/passwd", "..%2Fother"]:
    st, _ = user.call("GET", "/api/v1/files/content?path=" + p)
    check(st in (403, 404, 422), f"traversal '{p}' refused (HTTP {st})")
os.symlink("/etc", "/home/itest/etclink")
os.lchown("/home/itest/etclink", 10000, 10000)
st, body = user.call("GET", "/api/v1/files/content?path=etclink/passwd")
check(st in (403, 404, 422) and "root:" not in json.dumps(body), f"symlink to /etc cannot be read through the file manager (HTTP {st})")
st, _ = user.call("POST", "/api/v1/files/mkdir", {"path": "etclink/pwned"})
check(st in (403, 404, 422) and not os.path.exists("/etc/pwned"), "cannot create directories through a symlink out of the home")
os.symlink("/home/other/domains/secret.txt", "/home/itest/steal.txt")
os.lchown("/home/itest/steal.txt", 10000, 10000)
st, body = user.call("GET", "/api/v1/files/content?path=steal.txt")
check(st in (403, 404, 422) and "OTHER TENANT" not in json.dumps(body), "symlink to another tenant's file cannot be read")
st, body = user2.call("GET", "/api/v1/files/list?account_id=" + str(aid))
check(st == 404, "another user cannot browse this account via account_id")
st, body = user2.call("GET", "/api/v1/files/content?path=../itest/domains/example.test/public_html/index.html")
check(st in (403, 404, 422), "another user cannot traverse into this account")
# a FIFO in the home must not hang the helper
sh("mkfifo", "/home/itest/fifo")
os.chown("/home/itest/fifo", 10000, 10000)
t0 = time.time()
st, _ = user.call("GET", "/api/v1/files/content?path=fifo")
check(st in (200, 422) and time.time() - t0 < 10, "reading a FIFO does not hang the file manager")
# the helper really runs unprivileged: file operations leave no root-owned files
check(sh("find", "/home/itest", "-xdev", "-user", "root").stdout.strip() == "", "no root-owned files were created inside the home")

# ------------------------------------------------------------------------------------------------
print("== disk and bandwidth use, login link, MCP")
code, _, _ = curl("example.test", "/", scheme="https")
check(code == 200, "traffic to count")
time.sleep(0.5)
_, u = user.call("POST", f"/api/v1/accounts/{aid}/usage/refresh", None, 200)
u = u["usage"]
check(u["disk"]["files_bytes"] > 0 and u["disk"]["inodes"] > 0 and u["disk"]["measured_at"], f"disk use measured: {u['disk']['files_bytes']} bytes")
counted = u["bandwidth"]["bytes"]
check(counted > 0 and u["bandwidth"]["days"], f"web traffic counted from the real nginx logs: {counted} bytes")
_, again = admin.call("POST", f"/api/v1/accounts/{aid}/usage/refresh", None, 200)
check(again["usage"]["bandwidth"]["bytes"] == counted, "the same log lines are not counted twice")
user2.call("GET", f"/api/v1/accounts/{aid}/usage", None, 404)

_, tk = admin.call("POST", "/api/v1/auth/tokens", {"name": "billing", "scopes": ["read", "write", "login"]}, 201)


def bearer(port, tok, path, body):
    r = urllib.request.Request(f"https://127.0.0.1:{port}{path}", json.dumps(body).encode() if body is not None else None,
                               {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(r, context=ssl.create_default_context(cafile=CA), timeout=60) as res:
            return res.status, json.loads(res.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


st, link = bearer(2087, tk["token"], f"/api/v1/accounts/{aid}/login-url", None)
check(st == 201 and link["url"].startswith("https://127.0.0.1:2083/login-link#"), "a billing token makes a login link")
secret = link["url"].split("#", 1)[1]
visitor = Client(2083)
_, signed = visitor.call("POST", "/api/v1/auth/login-link", {"token": secret}, 200)
_, me = visitor.call("GET", "/api/v1/auth/me", None, 200)
check(me["user"]["username"] == "itest" and me["impersonating"], "the link signs in as the customer")
Client(2083).call("POST", "/api/v1/auth/login-link", {"token": secret}, 401)
status, _, _ = Client(2083).raw("GET", "/login-link")
check(status == 200, "the panel page answers the link address")

_, mine = user.call("POST", "/api/v1/auth/tokens", {"name": "assistant", "scopes": ["read", "write"]}, 201)


def tool(name, args):
    st, out = bearer(2083, mine["token"], "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    check(st == 200 and "result" in out, f"MCP {name} answered")
    return out["result"]["content"][0]["text"], out["result"]["isError"]


text, bad = tool("write_file", {"path": "domains/example.test/public_html/mcp.txt", "content": "written through MCP\n"})
check(not bad and os.stat("/home/itest/domains/example.test/public_html/mcp.txt").st_uid == 10000, "MCP writes files as the tenant")
text, bad = tool("get_usage", {})
check(not bad and '"username":"itest"' in text, "MCP reports the customer's own usage")
text, bad = tool("list_domains", {})
check(not bad and "example.test" in text, "MCP lists domains")
admin.call("GET", "/api/v1/usage", None, 200)

# ------------------------------------------------------------------------------------------------
print("== Phase 4: MariaDB")
MYSQL = ["mariadb", "--protocol=socket", "-N", "-B"]


def sql(user_, pw_, db, stmt):
    cmd = MYSQL + ["-u", user_, f"-p{pw_}"] + ([db] if db else []) + ["-e", stmt]
    return sh(*cmd)


DBPW = "a-long-db-password-1"
st, _ = user.call("POST", "/api/v1/databases", {"name": "shop"}, 201)
user.call("POST", "/api/v1/databases", {"name": "shop"}, 409)
user.call("POST", "/api/v1/databases", {"name": "x`; DROP DATABASE mysql;--"}, 422)
user.call("POST", "/api/v1/databases", {"name": "Bad Name"}, 422)
user2.call("POST", "/api/v1/databases", {"name": "x"}, 201)
check(sh("mariadb", "-N", "-e", "SHOW DATABASES LIKE 'itest\\_shop'").stdout.strip() == "itest_shop", "database created in MariaDB with the account prefix")
user.call("POST", "/api/v1/db-users", {"name": "app", "password": "short"}, 422)
_, du = user.call("POST", "/api/v1/db-users", {"name": "app", "password": DBPW}, 201)
duid = du["user"]["id"]
r = sql("itest_app", DBPW, "itest_shop", "SELECT 1")
check(r.returncode != 0, "database user without grants cannot use the schema")
_, dl = user.call("GET", "/api/v1/databases", None, 200)
shop_id = [x["id"] for x in dl["databases"] if x["name"] == "itest_shop"][0]
user.call("PUT", f"/api/v1/db-users/{duid}/grants", {"grants": [{"database_id": shop_id, "privileges": ["ALL"]}]}, 200)
r = sql("itest_app", DBPW, "itest_shop", "CREATE TABLE t (a INT); INSERT INTO t VALUES (41),(42); SELECT SUM(a) FROM t")
check(r.returncode == 0 and r.stdout.strip() == "83", f"granted user works on its database ({r.stderr.strip()})")
r = sql("itest_app", DBPW, "", "SHOW DATABASES")
check("itest_shop" in r.stdout and "mysql" not in r.stdout.split() and "other_x" not in r.stdout and "itest_other" not in r.stdout, "user sees only its own schema")
r = sql("itest_app", DBPW, "itest_shop", "SELECT LOAD_FILE('/etc/passwd')")
check("root:" not in r.stdout, "FILE privilege is not granted (LOAD_FILE returns nothing)")
r = sql("itest_app", DBPW, "", "CREATE DATABASE evil")
check(r.returncode != 0, "user cannot create schemas outside the panel")
r = sql("itest_app", DBPW, "", "SELECT user FROM mysql.user")
check(r.returncode != 0, "user cannot read the mysql schema")
check(sh("mariadb", "-N", "-e", "SELECT authentication_string FROM mysql.user WHERE User='itest_app'").stdout.startswith("*"), "only a native hash is stored in MariaDB")
check(DBPW not in open("/var/lib/hostrix/agent/journal.jsonl").read(), "database password never reached the agent journal")
user.call("PUT", f"/api/v1/db-users/{duid}/grants", {"grants": [{"database_id": shop_id, "privileges": ["GRANT OPTION"]}]}, 422)

# export -> destroy -> import round trip, through the tenant's home
_, ex = user.call("POST", f"/api/v1/databases/{shop_id}/export", None, 200)
dump = "/home/itest/" + ex["path"]
check(os.path.exists(dump) and os.stat(dump).st_uid == 10000 and (os.stat(dump).st_mode & 0o077) == 0, f"export written to the home as the tenant, private ({ex['path']})")
sql("itest_app", DBPW, "itest_shop", "DROP TABLE t")
st, _ = user.call("POST", f"/api/v1/databases/{shop_id}/import", {"path": ex["path"]}, 200)
r = sql("itest_app", DBPW, "itest_shop", "SELECT SUM(a) FROM t")
check(r.stdout.strip() == "83", "import restores the data")
user.call("POST", f"/api/v1/databases/{shop_id}/import", {"path": "../other/domains/secret.txt"}, 422)
user.call("POST", f"/api/v1/databases/{shop_id}/import", {"path": "etclink/passwd"}, 422)
with open("/home/itest/evil.sql", "w") as f:  # client-side commands in a dump must never become code execution
    f.write("\\! touch /tmp/hostrix-pwned\nSYSTEM touch /tmp/hostrix-pwned;\nSELECT 1;\n")
os.chown("/home/itest/evil.sql", 10000, 10000)
user.call("POST", f"/api/v1/databases/{shop_id}/import", {"path": "evil.sql"})
check(not os.path.exists("/tmp/hostrix-pwned"), "dump containing \\! / system is not executed on the server")
with open("/home/itest/grant.sql", "w") as f:  # a dump cannot escalate: the import runs as a one-schema throw-away user
    f.write("GRANT ALL ON *.* TO 'itest_app'@'localhost';\nCREATE USER evil@'%' IDENTIFIED BY 'x';\n")
os.chown("/home/itest/grant.sql", 10000, 10000)
user.call("POST", f"/api/v1/databases/{shop_id}/import", {"path": "grant.sql"})
check(sh("mariadb", "-N", "-e", "SELECT COUNT(*) FROM mysql.user WHERE User='evil'").stdout.strip() == "0", "dump cannot create users or escalate privileges")
r = sql("itest_app", DBPW, "", "SHOW DATABASES")
check("mysql" not in r.stdout.split(), "dump did not widen the user's grants")
st, _ = user.call("POST", f"/api/v1/databases/{shop_id}/optimize", None, 200)
check(st == 200, "table maintenance runs")

# remote access whitelist (affects the MariaDB host pattern only)
st, out = user.call("POST", "/api/v1/db-remote-hosts", {"cidr": "0.0.0.0/0"}, 422)
st, out = user.call("POST", "/api/v1/db-remote-hosts", {"cidr": "198.51.100.0/24"}, 201)
check(sh("mariadb", "-N", "-e", "SELECT Host FROM mysql.user WHERE User='itest_app' ORDER BY Host").stdout.split() == ["198.51.100.0/255.255.255.0", "localhost"], "remote host added to the MariaDB account")
user.call("DELETE", "/api/v1/db-remote-hosts?cidr=198.51.100.0/24", None, 204)
check(sh("mariadb", "-N", "-e", "SELECT Host FROM mysql.user WHERE User='itest_app'").stdout.split() == ["localhost"], "remote host removed again")
check([l.split()[3] for l in sh("ss", "-ltnH", "sport = :3306").stdout.splitlines()] == ["127.0.0.1:3306"], "MariaDB listens on loopback only")
user.call("POST", "/api/v1/server/mariadb-remote", {"enable": True}, 403)

print("== Phase 4: phpMyAdmin single sign-on")
PMA = ["curl", "-sS", "--cacert", "/etc/hostrix/tls/panel.crt", "--max-time", "30", "-o", "/tmp/pma_body", "-D", "/tmp/pma_hdr", "-w", "%{http_code}", "-c", "/tmp/pma_jar", "-b", "/tmp/pma_jar"]
_, sso = user.call("POST", "/api/v1/databases/sso", None, 200)
check("token" not in sso["url"] and sso["token"] not in sso["url"], "token is not part of the URL")
port = sso["url"].split("//")[1].split("/")[0].rsplit(":", 1)[1]
PMAHOST = "panel.test"  # the panel certificate is issued for the installer hostname; resolve it locally
url = f"https://{PMAHOST}:{port}/hostrix-signon.php"
PMA += ["--resolve", f"{PMAHOST}:{port}:127.0.0.1"]
check(sh(*PMA, "-X", "GET", url).stdout.strip() == "405", "sign-on endpoint refuses GET (token cannot be sent in a URL)")
check(sh(*PMA, "-X", "POST", "-d", "token=bogus", url).stdout.strip() == "400", "malformed token rejected")
r = sh(*PMA, "-X", "POST", "--data-urlencode", "token=" + sso["token"], url)
check(r.stdout.strip() == "303", f"valid token signs in (HTTP {r.stdout.strip()})")
hdr = open("/tmp/pma_hdr").read().lower()
check("samesite=strict" in hdr and "httponly" in hdr and "secure" in hdr, "session cookie is Secure, HttpOnly, SameSite=Strict")
r = sh(*PMA, f"https://{PMAHOST}:{port}/index.php?route=/server/databases")
body = open("/tmp/pma_body", errors="replace").read()
check(r.stdout.strip() == "200" and "itest_shop" in body, "phpMyAdmin shows the tenant's database")
check("other_x" not in body, "phpMyAdmin session is the limited tenant user (other tenants' databases are not listed)")
r = sh(*PMA, "-X", "POST", "--data-urlencode", "token=" + sso["token"], url)
check(r.stdout.strip() == "403", "the token cannot be used twice")
check(sh("bash", "-c", "ls /var/lib/hostrix/pma/sso | wc -l").stdout.strip() == "0", "no token files linger")
users_now = sh("mariadb", "-N", "-e", "SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'hxsso\\_%' OR User LIKE 'hxtmp\\_%'").stdout.strip()
print("   temporary SSO users still present until they expire:", users_now)

# ------------------------------------------------------------------------------------------------
print("== Phase 4: DNS (PowerDNS)")
HXIP = os.environ.get("HX_IP", "127.0.0.1")


NSADDR = sh("bash", "-c", r"ip -4 -o addr show scope global | head -1 | sed -E 's@.* inet ([0-9.]+)/.*@\1@'").stdout.strip() or "127.0.0.1"  # PowerDNS binds the host's global address


def dig(name, typ, server=None):
    server = server or NSADDR
    return sh("dig", "+short", "+time=3", "+tries=2", f"@{server}", name, typ).stdout.strip()


_, zl = user.call("GET", "/api/v1/dns/zones", None, 200)
zones = {z["name"]: z for z in zl["zones"]}
check("example.test" in zones and zones["example.test"]["status"] == "active", f"zone created with the domain ({sorted(zones)})")
zid = zones["example.test"]["id"]
check(dig("example.test", "A") == HXIP, "A record from the default template answers authoritatively")
check(dig("www.example.test", "CNAME") == "example.test.", "www CNAME from the template")
check(dig("example.test", "MX") == "10 mail.example.test.", "MX from the template")
check("v=spf1" in dig("example.test", "TXT"), "SPF TXT from the template")
check("ns1.panel.test." in dig("example.test", "NS"), "NS from the panel settings")
check(dig("blog.example.test", "A") == HXIP, "subdomain gets an A record in the parent zone")
check(dig("alias.test", "A") == HXIP, "alias domain has its own zone")
_, recs = user.call("GET", f"/api/v1/dns/zones/{zid}/records", None, 200)
sysrec = [r for r in recs["records"] if r["managed_by"] == "system"]
check(len(sysrec) >= 1, "subdomain record is system-managed")
user.call("DELETE", f"/api/v1/dns/zones/{zid}/records/{sysrec[0]['id']}", None, 403)
user.call("POST", f"/api/v1/dns/zones/{zid}/records", {"name": "shop", "type": "A", "content": "198.51.100.4", "ttl": 300}, 201)
check(dig("shop.example.test", "A") == "198.51.100.4", "added record is live in PowerDNS")
st, out = user.call("POST", f"/api/v1/dns/zones/{zid}/records", {"name": "shop", "type": "CNAME", "content": "x.example.net"}, 422)
user.call("POST", f"/api/v1/dns/zones/{zid}/records", {"name": "@", "type": "CNAME", "content": "x.example.net"}, 422)
user.call("POST", f"/api/v1/dns/zones/{zid}/records", {"name": "t", "type": "TXT", "content": "v=DKIM1; k=rsa; p=" + "A" * 600, "ttl": 300}, 201)
check(len(dig("t.example.test", "TXT")) > 600, "long TXT value is chunked and served")
user2.call("GET", f"/api/v1/dns/zones/{zid}/records", None, 404)
user2.call("POST", f"/api/v1/dns/zones/{zid}/records", {"name": "x", "type": "A", "content": "1.2.3.4"}, 404)
rid = [r for r in user.call("GET", f"/api/v1/dns/zones/{zid}/records", None, 200)[1]["records"] if r["name"] == "shop"][0]["id"]
user.call("DELETE", f"/api/v1/dns/zones/{zid}/records/{rid}", None, 204)
check(dig("shop.example.test", "A") == "", "deleted record disappears")
st, out = user.call("POST", f"/api/v1/dns/zones/{zid}/dnssec", {"enabled": True}, 200)
check(len(out["ds"]) >= 1 and " 13 " in out["ds"][0], f"DNSSEC enabled, DS record returned ({out['ds'][:1]})")
check(dig("example.test", "DNSKEY") != "", "zone serves DNSKEY")
user.call("POST", f"/api/v1/dns/zones/{zid}/dnssec", {"enabled": False}, 200)
check(dig("example.test", "DNSKEY") == "", "DNSSEC disabled again")
check(sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", "http://127.0.0.1:8081/api/v1/servers/localhost/zones").stdout.strip() in ("401", "403"), "PowerDNS API refuses unauthenticated requests")
check(sh("ss", "-ltn", "sport = :8081").stdout.count("0.0.0.0:8081") == 0 and sh("ss", "-ltn", "sport = :8081").stdout.count("*:8081") == 0, "PowerDNS API listens on loopback only")
r = sh("dig", "+short", "+time=3", "+tries=1", f"@{NSADDR}", "example.test", "AXFR")
check("SOA" not in r.stdout and "A\t" not in r.stdout, "zone transfers are refused by default")
user.call("PUT", "/api/v1/dns/template", {"records": []}, 403)

# ------------------------------------------------------------------------------------------------
print("== Phase 4: FTP (Pure-FTPd, TLS only)")
import ftplib

FTPPW = "a-long-ftp-password"
_, fa = user.call("POST", "/api/v1/ftp-accounts", {"name": "dev", "password": FTPPW, "home_subdir": "domains/example.test/public_html"}, 201)
fid = fa["account"]["id"]
user.call("POST", "/api/v1/ftp-accounts", {"name": "bad", "password": FTPPW, "home_subdir": "../other"}, 422)
user.call("POST", "/api/v1/ftp-accounts", {"name": "bad2", "password": FTPPW, "home_subdir": "/etc"}, 422)
check("$2" in open("/etc/pure-ftpd/pureftpd.passwd").read() and FTPPW not in open("/etc/pure-ftpd/pureftpd.passwd").read(), "FTP password stored only as a bcrypt hash")
check(oct(os.stat("/etc/pure-ftpd/pureftpd.passwd").st_mode & 0o777) == "0o600", "FTP password file is root-only")
time.sleep(1)
ctx = ssl.create_default_context(cafile="/etc/ssl/private/pure-ftpd.pem")  # pinned: the server's own self-signed certificate
ctx.check_hostname = False


def ftps(pw):
    f = ftplib.FTP_TLS(context=ctx, timeout=20)
    f.connect("127.0.0.1", 21)
    f.auth()
    f.login("itest_dev", pw)
    f.prot_p()
    return f


f = ftps(FTPPW)
f.storbinary("STOR ftp-upload.txt", __import__("io").BytesIO(b"uploaded over FTPS"))
check("ftp-upload.txt" in f.nlst(), "FTPS login, TLS data channel, upload")
check(open("/home/itest/domains/example.test/public_html/ftp-upload.txt").read() == "uploaded over FTPS" and os.stat("/home/itest/domains/example.test/public_html/ftp-upload.txt").st_uid == 10000, "uploaded file is owned by the tenant uid")
try:
    f.cwd("..")
    listing = f.nlst()
    check("index.html" not in listing and "ftp-upload.txt" in listing, "FTP user is chrooted to its directory")
except ftplib.error_perm:
    check(True, "FTP user cannot leave its directory")
f.quit()
try:
    ftps("wrong-password-xx")
    check(False, "wrong FTP password must be refused")
except ftplib.error_perm:
    check(True, "wrong FTP password refused")
plain = ftplib.FTP(timeout=10)
plain.connect("127.0.0.1", 21)
try:
    plain.login("itest_dev", FTPPW)
    check(False, "plain-text FTP login must be refused")
except (ftplib.error_perm, ftplib.error_temp, EOFError, ConnectionError):
    check(True, "plain-text FTP login refused (TLS is mandatory)")
user.call("PATCH", f"/api/v1/ftp-accounts/{fid}", {"status": "suspended"}, 200)
time.sleep(1)
try:
    ftps(FTPPW)
    check(False, "disabled FTP account must not log in")
except ftplib.error_perm:
    check(True, "disabled FTP account refused")
user.call("PATCH", f"/api/v1/ftp-accounts/{fid}", {"status": "active"}, 200)

# ------------------------------------------------------------------------------------------------
print("== Phase 4: SSH keys, SFTP chroot, jailed shell")
sh("bash", "-c", "rm -rf /tmp/sk && mkdir /tmp/sk && ssh-keygen -q -t ed25519 -N '' -f /tmp/sk/id -C test")
pub = open("/tmp/sk/id.pub").read().strip()
user.call("POST", "/api/v1/ssh-keys", {"label": "opts", "public_key": 'command="/bin/sh" ' + pub}, 422)
user.call("POST", "/api/v1/ssh-keys", {"label": "t", "public_key": pub}, 201)
user.call("POST", "/api/v1/ssh-keys", {"label": "dup", "public_key": pub}, 409)
check(oct(os.stat("/etc/ssh/hostrix-keys/itest").st_mode & 0o777) in ("0o644", "0o640") and os.stat("/etc/ssh/hostrix-keys/itest").st_uid == 0, "authorized keys live in a root-owned file")
SSH = ["ssh", "-i", "/tmp/sk/id", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]
time.sleep(1)
r = sh(*SSH, "itest@127.0.0.1", "id")
check(r.returncode != 0 and "uid=" not in r.stdout, "no shell by default (SFTP only)")
batch = "/tmp/sk/batch"
open(batch, "w").write("pwd\nls\nput /tmp/sk/id.pub sftp-upload.pub\nls\n")
r = sh("sftp", "-i", "/tmp/sk/id", "-b", batch, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "itest@127.0.0.1")
check(r.returncode == 0 and "sftp-upload.pub" in r.stdout and os.path.exists("/home/itest/sftp-upload.pub"), f"SFTP login by key and upload ({r.stderr.strip()[:200]})")
check(os.stat("/home/itest/sftp-upload.pub").st_uid == 10000, "SFTP upload is owned by the tenant")
open(batch, "w").write("cd /\nls\ncd ../..\nls\nget /etc/passwd /tmp/sk/passwd\n")
r = sh("sftp", "-i", "/tmp/sk/id", "-b", batch, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "itest@127.0.0.1")
check(not os.path.exists("/tmp/sk/passwd") and "etc" not in r.stdout.split(), "SFTP is chrooted: /etc/passwd is not reachable")
r = sh("ssh", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=password", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "itest@127.0.0.1", "true")
check(r.returncode != 0 and "Permission denied" in r.stderr, "password authentication is not accepted")
r = sh(*SSH, "-N", "-L", "9999:127.0.0.1:3306", "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=5", "itest@127.0.0.1", "true")
check(r.returncode != 0, "port forwarding through the SFTP account is disabled")

st, _ = user.call("PATCH", f"/api/v1/accounts/{aid}/shell", {"mode": "jailed"})
check(st in (403, 404), "customer cannot grant themselves a shell")
admin.call("PATCH", f"/api/v1/accounts/{aid}/shell", {"mode": "jailed"}, 200)
time.sleep(1)
r = sh(*SSH, "itest@127.0.0.1", "id -u; whoami; cat /etc/hostrix/agent.key; ls /home; hostname")
print("   jailed shell output:", r.stdout.strip().replace("\n", " | "), "|", r.stderr.strip()[:200])
check(r.returncode == 0 and r.stdout.split()[0] == "10000", "jailed shell runs as the tenant uid")
check("other" not in r.stdout.split() and "hostrix-" not in r.stdout, "jailed shell cannot see other tenants' homes or panel secrets")
r = sh(*SSH, "itest@127.0.0.1", "cat /home/itest/sftp-upload.pub && ls /proc | grep -c '^[0-9]'")
check(r.returncode == 0 and "ssh-ed25519" in r.stdout, "the tenant's own files are visible in the shell")
r = sh(*SSH, "itest@127.0.0.1", "ls /home/other 2>&1; cat /root/.bashrc 2>&1; ls /etc/hostrix 2>&1")
check("secret.txt" not in r.stdout and "agent.key" not in r.stdout, "other tenants and /etc/hostrix are not visible in the jail")
admin.call("PATCH", f"/api/v1/accounts/{aid}/shell", {"mode": "none"}, 200)

# unauthorizing / deleting a key removes access immediately
_, kl = user.call("GET", "/api/v1/ssh-keys", None, 200)
kid = [k["id"] for k in kl["keys"] if k["label"] == "t"][0]
user.call("PATCH", f"/api/v1/ssh-keys/{kid}", {"authorized": False}, 200)
time.sleep(1)
r = sh(*SSH, "itest@127.0.0.1", "true")
check(r.returncode != 0, "revoked key no longer logs in")
user.call("PATCH", f"/api/v1/ssh-keys/{kid}", {"authorized": True}, 200)
_, gen = user.call("POST", "/api/v1/ssh-keys/generate", {"label": "gen"}, 201)
check("BEGIN OPENSSH PRIVATE KEY" in gen["private_key"] and "BEGIN OPENSSH PRIVATE KEY" not in json.dumps(user.call("GET", "/api/v1/ssh-keys", None, 200)[1]), "generated private key is shown once and never stored")

# ------------------------------------------------------------------------------------------------
print("== Phase 4: suspension revokes FTP and SSH")
admin.call("POST", f"/api/v1/accounts/{aid}/suspend", {"reason": "phase4"}, 200)
time.sleep(1)
try:
    ftps(FTPPW)
    check(False, "suspended account must not use FTP")
except (ftplib.error_perm, ftplib.error_temp, EOFError, ConnectionError):
    check(True, "FTP refused while suspended")
r = sh(*SSH, "itest@127.0.0.1", "true")
check(r.returncode != 0, "SSH/SFTP refused while suspended")
admin.call("POST", f"/api/v1/accounts/{aid}/unsuspend", None, 200)
time.sleep(1)
f = ftps(FTPPW)
f.quit()
check(True, "FTP works again after unsuspending")

# ------------------------------------------------------------------------------------------------
print("== suspend / unsuspend / delete")
admin.call("POST", f"/api/v1/accounts/{aid}/suspend", {"reason": "integration"}, 200)
code, body, _ = curl("example.test", "/")
check(code == 503, f"suspended account's website answers 503 (got {code})")
code, _, _ = curl("example.test", "/", scheme="https")
check(code == 503, "also over HTTPS")
chage = sh("chage", "-l", "itest").stdout
check("1970" in chage.split("Account expires")[1].splitlines()[0], "suspended account is expired at OS level")
admin.call("POST", f"/api/v1/accounts/{aid}/unsuspend", None, 200)
code, body, _ = curl("example.test", "/")
check(code == 200, "unsuspended site is back")

_, svc = admin.call("GET", "/api/v1/server/services", None, 200)
check(any(s["name"] == "nginx" and s["active"] == "active" for s in svc["services"]), "nginx reported active by the agent")
admin.call("POST", "/api/v1/server/services/hostrix-agent/stop", None, 403)
_, stats = admin.call("GET", "/api/v1/server/stats", None, 200)
check(stats["mem_total"] > 0, "dashboard stats")

# deleting an account removes its vhosts and pool; nginx keeps working
admin.call("DELETE", f"/api/v1/accounts/{aid}", None, 204)
try:
    pwd.getpwnam("itest")
    check(False, "linux user must be gone")
except KeyError:
    check(True, "linux user removed")
check(not os.path.exists("/home/itest"), "home directory removed")
check(not any(f.endswith(".conf") for f in os.listdir("/etc/nginx/hostrix.d")), "all of the tenant's vhosts removed")
check(not os.path.exists(f"/etc/php/{php}/fpm/pool.d/hostrix-u10000.conf"), "PHP pool removed")
check(not os.path.exists("/etc/hostrix/certs/example.test"), "certificates removed")
check(sh("mariadb", "-N", "-e", "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name LIKE 'itest\_%'").stdout.strip() == "0", "databases dropped with the account")
check(sh("mariadb", "-N", "-e", "SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'itest\_%'").stdout.strip() == "0", "database users dropped with the account")
check(dig("example.test", "A") == "" and dig("alias.test", "A") == "", "DNS zones removed with the account")
check("itest_dev" not in open("/etc/pure-ftpd/pureftpd.passwd").read(), "FTP accounts removed with the account")
check(not os.path.exists("/etc/ssh/hostrix-keys/itest") and not os.path.exists("/srv/hostrix-sftp/itest"), "SSH keys and SFTP jail removed with the account")
check(sh("nginx", "-t").returncode == 0, "nginx configuration still valid")
code, _, _ = curl("example.test", "/")
check(code in (0, 444), "removed site no longer served")
admin.call("DELETE", f"/api/v1/accounts/{aid}", None, 404)

# the other tenant is untouched
check(os.path.exists("/home/other/domains/secret.txt"), "other tenant's files untouched")
status, raw, hdrs = admin.raw("GET", "/")
check("content-security-policy" in {k.lower() for k in hdrs} and "strict-transport-security" in {k.lower() for k in hdrs}, "UI served with security headers")
print("FLOW OK")
