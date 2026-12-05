"""Small panel client for protection.py (TLS pinned to the panel certificate)."""
import http.cookiejar, json, ssl, subprocess, sys, urllib.error, urllib.request

CA = "/etc/hostrix/tls/panel.crt"


class Client:
    def __init__(self, port, host="127.0.0.1"):
        self.base = f"https://{host}:{port}"
        ctx = ssl.create_default_context(cafile=CA)
        ctx.check_hostname = host == "127.0.0.1"  # the certificate does not name the container's address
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
            with self.opener.open(req, timeout=180) as r:
                status, body = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read()
        except OSError as e:  # a banned address gets no answer
            status, body = 0, str(e).encode()
        if expect is not None and status != expect:
            sys.exit(f"{method} {path}: expected {expect}, got {status}: {body[:600]!r}")
        return status, body

    def call(self, method, path, body=None, expect=None):
        data = json.dumps(body).encode() if body is not None else None
        status, raw = self.raw(method, path, data, "application/json" if body is not None else None, expect)
        return status, (json.loads(raw) if raw else {})

    def login(self, user, password):
        out = self.call("POST", "/api/v1/auth/login", {"username": user, "password": password}, 200)[1]
        self.csrf = out["csrf_token"]


def check(cond, msg):
    if not cond:
        sys.exit("CHECK FAILED: " + msg)
    print("   ok:", msg, flush=True)


def sh(*cmd):
    return subprocess.run(list(cmd), capture_output=True, text=True)
