#!/usr/bin/env python3
"""Runs inside the test container: creates a mailbox through the panel API and uses webmail the way
a browser does."""
import html, http.cookiejar, imaplib, json, os, re, smtplib, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

TLS = ssl.create_default_context(cafile="/etc/hostrix/tls/panel.crt")  # panel and webmail share it
MAILTLS = ssl.create_default_context()
MAILTLS.check_hostname, MAILTLS.verify_mode = False, ssl.CERT_NONE  # the mail certificate names the host only
BOX, BOXPASS = "info@example.test", "mailbox-password-123"


def check(cond, msg):
    if not cond:
        sys.exit("CHECK FAILED: " + msg)
    print("   ok:", msg)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self, base):
        self.base, self.jar = base, http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(self.jar),
                                                  urllib.request.HTTPSHandler(context=TLS))
        self.csrf = ""

    def req(self, path, data=None, method=None, headers=()):
        r = urllib.request.Request(self.base + path, data=data, method=method)
        for k, v in headers:
            r.add_header(k, v)
        try:
            with self.opener.open(r, timeout=120) as x:
                return x.status, x.read().decode("utf-8", "replace"), x.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), e.headers

    def api(self, method, path, body=None, expect=200):
        data = json.dumps(body).encode() if body is not None else None
        st, out, _ = self.req(path, data, method, [("Content-Type", "application/json"), ("X-CSRF-Token", self.csrf)])
        if st != expect:
            sys.exit(f"{method} {path}: expected {expect}, got {st}: {out[:400]}")
        if method != "GET":
            time.sleep(0.5)
        return json.loads(out) if out else {}

    def login(self, user, password):
        self.csrf = self.api("POST", "/api/v1/auth/login", {"username": user, "password": password})["csrf_token"]

    def form(self, path, fields, headers=()):
        return self.req(path, urllib.parse.urlencode(fields).encode(), "POST",
                        [("Content-Type", "application/x-www-form-urlencoded"), *headers])

    def follow(self, location):
        return self.req("/" + location.lstrip("./"))


def assets(b, page, what):
    """Every style sheet, script and picture of a page loads, as a browser would need them to."""
    urls = [html.unescape(u) for u in re.findall(r'<(?:link\b[^>]*?\bhref|script\b[^>]*?\bsrc|img\b[^>]*?\bsrc)="([^"]+)"', page)]
    urls = [u for u in urls if not re.match(r"(https?:|data:|#|$)", u)]
    check(any(".css" in u for u in urls) and any(".js" in u for u in urls), f"{what}: the page names styles and scripts")
    bad = [(u, st) for u in urls for st in [b.req("/" + u.lstrip("./"))[0]] if st != 200]
    check(not bad, f"{what}: all {len(urls)} files it needs load {bad[:8]}")


def webmail():
    return Browser("https://127.0.0.1:2095")


def signed_in(b, status, headers, what):
    check(status in (302, 303) and "_task=mail" in headers.get("Location", ""), f"{what}: signed in ({status} {headers.get('Location')})")
    st, page, _ = b.follow(headers["Location"])
    check(st == 200 and BOX in page and "rcmloginuser" not in page, f"{what}: the mailbox opens")
    assets(b, page, what)


def imap(host, password, secure=False):
    try:
        c = imaplib.IMAP4_SSL(host, 993, ssl_context=MAILTLS) if secure else imaplib.IMAP4(host, 143)
        c.login(BOX, password)
        c.logout()
        return True
    except imaplib.IMAP4.error:
        return False


def smtp(host, password):
    c = smtplib.SMTP(host, 587, timeout=60)
    try:
        c.starttls(context=MAILTLS)
        c.login(BOX, password)
        return True
    except smtplib.SMTPAuthenticationError:
        return False
    finally:
        c.close()


admin = Browser("https://127.0.0.1:2087")
admin.login("admin", os.environ["HX_PASS"])
pk = admin.api("POST", "/api/v1/packages", {"name": "W", "disk_mb": 512, "memory_mb": 256, "cpu_percent": 50, "max_processes": 150,
                                            "max_domains": 2, "max_subdomains": 2, "max_aliases": 2, "php_max_children": 4}, 201)
admin.api("POST", "/api/v1/accounts", {"username": "wmuser", "email": "w@example.com", "password": "longenoughpassword",
                                       "package_id": pk["package"]["id"]}, 201)
user = Browser("https://127.0.0.1:2083")
user.login("wmuser", "longenoughpassword")
dom = user.api("POST", "/api/v1/domains", {"name": "example.test", "type": "primary"}, 201)["domain"]["id"]
user.api("POST", f"/api/v1/mail/domains/{dom}", None, 201)
box = user.api("POST", "/api/v1/mail/mailboxes", {"domain_id": dom, "local_part": "info", "password": BOXPASS, "quota_mb": 100}, 201)["mailbox"]["id"]
view = user.api("GET", "/api/v1/mail")["webmail"]
check(view == {"available": True, "one_click": True, "url": "https://127.0.0.1:2095/"}, f"the panel offers webmail: {view}")

# --- sign-in with the mailbox password
w = webmail()
st, page, _ = w.req("/?_task=login")
check(st == 200 and "rcmloginuser" in page, "login page on port 2095")
assets(w, page, "login page")
token = re.search(r'name="_token" value="([^"]+)"', page).group(1)
st, _, h = w.form("/?_task=login", {"_token": token, "_task": "login", "_action": "login", "_user": BOX, "_pass": BOXPASS})
signed_in(w, st, h, "mailbox password")

# --- send a message to itself from webmail and see it arrive
st, _, h = w.req("/?_task=mail&_action=compose")
check(st in (302, 303), f"compose starts ({st})")
st, page, _ = w.follow(h["Location"])
cid = re.search(r"_id=([0-9a-f]+)", h["Location"]).group(1)
rt = re.search(r'"request_token":"([^"]+)"', page).group(1)
identity = re.search(r'<select[^>]*name="_from"[^>]*>\s*<option value="(\d+)"', page) or re.search(r'name="_from"[^>]*value="(\d+)"', page)
check(identity is not None, "compose page has the sender")
subject = "hostrix-webmail-%d" % int(time.time())
st, page, _ = w.form("/?_task=mail&_action=send&_framed=1", {"_token": rt, "_task": "mail", "_action": "send", "_id": cid,
                     "_from": identity.group(1), "_to": BOX, "_subject": subject, "_message": "hello from webmail", "_is_html": "0",
                     "_store_target": "Sent"}, [("X-Roundcube-Request", rt)])
check(st == 200 and "sent_successfully" in page, "webmail sends: " + html.unescape(" ".join(re.findall(r"display_message\(([^)]*)\)", page)))[:300])
found = False
for _ in range(60):
    c = imaplib.IMAP4("127.0.0.1", 143)
    c.login(BOX, BOXPASS)
    c.select("INBOX")
    found = bool(c.search(None, "SUBJECT", subject)[1][0].split())
    c.logout()
    if found:
        break
    time.sleep(2)
check(found, "the message arrives in the inbox")

# --- one click from the panel
r = user.api("POST", f"/api/v1/mail/mailboxes/{box}/webmail")
check(r["url"] == "https://127.0.0.1:2095/?_task=login" and r["token"] not in r["url"], "the panel hands out a token")
foreign = webmail()
st, page, h = foreign.form("/?_task=login", {"_hostrix_token": r["token"]}, [("Sec-Fetch-Site", "cross-site")])
check(st not in (302, 303), "another site cannot use a token")
w = webmail()
st, _, h = w.form("/?_task=login", {"_hostrix_token": r["token"]}, [("Sec-Fetch-Site", "same-site")])
signed_in(w, st, h, "one click")
again = webmail()
st, page, h = again.form("/?_task=login", {"_hostrix_token": r["token"]})
check(st not in (302, 303) and "invalid or has expired" in page, f"a token works once ({st})")
st, _, h = w.form("/?_task=login", {"_hostrix_token": user.api("POST", f"/api/v1/mail/mailboxes/{box}/webmail")["token"]})
signed_in(w, st, h, "one click while signed in")

# --- the temporary password behind it
r = user.api("POST", f"/api/v1/mail/mailboxes/{box}/webmail")
temp = json.load(open("/var/lib/hostrix-webmail/sso/" + r["token"]))["pass"]
ip = subprocess.check_output(["hostname", "-I"]).split()[0].decode()
check(imap("127.0.0.1", temp) and smtp("127.0.0.1", temp), "temporary password works on this machine")
check(not imap(ip, temp, True) and not smtp(ip, temp), "temporary password refused from the network")
check(imap(ip, BOXPASS, True), "mailbox password still works from the network")
user.api("PATCH", f"/api/v1/mail/mailboxes/{box}", {"status": "suspended"})
user.api("PATCH", f"/api/v1/mail/mailboxes/{box}", {"status": "active"})
check(not imap("127.0.0.1", temp), "suspending the mailbox ends the temporary password")
for f in ("/var/lib/hostrix/agent/journal.jsonl",):
    check(temp not in open(f).read() and r["token"] not in open(f).read(), "no secrets in the journal")
