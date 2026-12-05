#!/usr/bin/env python3
"""Real-system check of Server Protection: runs inside an installed test container
(HX_PROTECTION=1 HX_NO_ACME=1 test/integration/run.sh). Needs network access: the guards are
installed from Ubuntu's repositories."""
import os, re, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client import Client, check, sh  # noqa: E402

admin = Client(2087)
PASS = os.environ["HX_PASS"]
admin.login("admin", PASS)
FW = "/api/v1/server/firewall"
G = "/api/v1/server/guards"


def table():
    return sh("nft", "list", "table", "inet", "hostrix").stdout


print("== firewall")
st = admin.call("GET", FW, None, 200)[1]
check(st["available"] and not st["config"]["enabled"], "nftables is available and the firewall starts off")
on = {"enabled": True, "closed_services": [], "rules": [{"action": "allow", "protocol": "tcp", "port_from": 8099, "port_to": 8099}]}
st = admin.call("PUT", FW, on, 200)[1]
check(st["deadline"] > time.time() and "policy drop" in table(), "new rules are live and wait for confirmation")
check(sh("systemctl", "is-active", "hostrix-fw-revert.timer").stdout.strip() == "active", "the undo timer runs")
st = admin.call("POST", FW + "/confirm", None, 200)[1]
check(not st.get("deadline") and sh("systemctl", "is-enabled", "hostrix-firewall.service").stdout.strip() == "enabled", "confirmed rules load at boot")
check(sh("systemctl", "restart", "hostrix-firewall.service").returncode == 0 and "8099" in table(), "the boot unit loads the saved rules")

print("== a change nobody confirms is undone by the timer (waits about 100 s)")
admin.call("PUT", FW, {**on, "rules": [{"action": "allow", "protocol": "tcp", "port_from": 8100, "port_to": 8100}]}, 200)
check("8100" in table(), "unconfirmed rule is live")
for _ in range(60):
    time.sleep(3)
    if "8100" not in table():
        break
check("8100" not in table() and "8099" in table(), "the timer restored the confirmed rules")

print("== blocking")
admin.call("POST", FW + "/blocks", {"cidr": "203.0.113.50", "minutes": 30, "reason": "test"}, 200)
admin.call("POST", FW + "/blocks", {"cidr": "198.51.100.0/24"}, 200)
t = table()
check("203.0.113.50" in t and "198.51.100.0/24" in t, "temporary and permanent blocks are in the kernel")
admin.call("POST", FW + "/blocks", {"cidr": "127.0.0.1"}, 422)
admin.call("DELETE", FW + "/blocks", {"cidr": "203.0.113.50/32"}, 200)
check("203.0.113.50" not in table(), "unblocked")


def install(tool, key):
    print(f"== install {tool}")
    admin.call("POST", G + "/install", {"tool": tool, "password": PASS, "share_signals": True}, 200)
    for _ in range(200):
        time.sleep(3)
        s = admin.call("GET", G, None, 200)[1][key]
        if s["state"] in ("done", "failed"):
            break
    if s["state"] != "done":
        sys.exit(f"CHECK FAILED: {tool}: {s}\n" + sh("journalctl", "-u", f"hostrix-guard-{tool}", "--no-pager", "-n", "40").stdout)
    check(s["installed"] and s["running"], f"{tool} is installed and running")
    return s


f = install("fail2ban", "fail2ban")
names = {j["name"] for j in f["jails"]}
check({"sshd", "hostrix-panel", "pure-ftpd"} <= names, f"jails are active: {sorted(names)}")
st = admin.call("PUT", G + "/fail2ban", {"ban_minutes": 30, "find_minutes": 10, "max_retry": 3, "ignore": []}, 200)[1]
check(st["fail2ban"]["settings"]["max_retry"] == 3 and st["fail2ban"]["running"], "settings changed from the panel")
time.sleep(3)

print("== a visitor who keeps guessing the panel password is banned, and can be unblocked")
# the guesser needs an address that is not the server's own: Fail2ban never bans those
ip, server = "10.99.0.2", "10.99.0.1"
for c in ["ip netns add guest", "ip link add hx0 type veth peer name hx1", "ip link set hx1 netns guest",
          f"ip addr add {server}/24 dev hx0", "ip link set hx0 up",
          f"ip netns exec guest ip addr add {ip}/24 dev hx1", "ip netns exec guest ip link set hx1 up"]:
    sh(*c.split())


def guess():
    return sh("ip", "netns", "exec", "guest", "curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
              "-H", "Content-Type: application/json", "-d", '{"username":"nobody","password":"wrong-password"}',
              f"https://{server}:2087/api/v1/auth/login").stdout


codes = [guess() for _ in range(6)]
check(codes[0] == "401", f"the guesser reaches the panel: {codes}")
banned = []
for _ in range(20):
    time.sleep(1)
    jails = admin.call("GET", G, None, 200)[1]["fail2ban"]["jails"]
    banned = [j for j in jails if j["name"] == "hostrix-panel"][0]["banned"]
    if ip in banned:
        break
check(ip in banned, f"{ip} is banned")
check(guess() == "000", "the banned guesser gets no answer")
admin.call("DELETE", FW + "/blocks", {"cidr": ip}, 200)
jails = admin.call("GET", G, None, 200)[1]["fail2ban"]["jails"]
check(ip not in [j for j in jails if j["name"] == "hostrix-panel"][0]["banned"], "unblocking in the panel lifts the Fail2ban ban")
check(guess() in ("401", "429"), "the guesser reaches the panel again")
admin.call("POST", FW + "/blocks", {"cidr": ip}, 200)
check(guess() == "000", "an address blocked in the panel is dropped")
admin.call("DELETE", FW + "/blocks", {"cidr": ip}, 200)
check(guess() in ("401", "429"), "and reaches the panel again once unblocked")
st = admin.call("POST", G + "/fail2ban/power", {"on": False}, 200)[1]
check(not st["fail2ban"]["running"], "switched off")
st = admin.call("POST", G + "/fail2ban/power", {"on": True}, 200)[1]
check(st["fail2ban"]["running"], "switched on")

install("crowdsec", "crowdsec")
check(sh("systemctl", "is-active", "crowdsec-firewall-bouncer").stdout.strip() == "active", "the CrowdSec bouncer runs")
sh("cscli", "decisions", "add", "--ip", "203.0.113.77", "--duration", "1h")
st = admin.call("GET", G, None, 200)[1]
check(any(d["value"] == "203.0.113.77" for d in st["crowdsec"]["decisions"]), "decisions are listed")
admin.call("DELETE", FW + "/blocks", {"cidr": "203.0.113.77"}, 200)
st = admin.call("GET", G, None, 200)[1]
check(not any(d["value"] == "203.0.113.77" for d in st["crowdsec"]["decisions"]), "unblocking lifts the CrowdSec decision")
st = admin.call("POST", G + "/crowdsec/power", {"on": False}, 200)[1]
check(not st["crowdsec"]["running"], "CrowdSec switched off")
admin.call("POST", G + "/crowdsec/power", {"on": True}, 200)


def attack(host="victim.test", *extra):
    time.sleep(3)  # nginx reloads gracefully; loading the rules takes a moment
    return sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: " + host,
              "-H", "Cookie: session=topsecret", *extra, "http://127.0.0.1/?q=<script>alert(1)</script>").stdout


# a real website: nginx answers unknown host names itself, before any rule is looked at
pk = admin.call("POST", "/api/v1/packages", {"name": "WAF", "disk_mb": 256, "max_domains": 3}, 201)[1]["package"]["id"]


def site(user, domain):
    admin.call("POST", "/api/v1/accounts", {"username": user, "email": user + "@example.com", "password": "longenoughpassword",
                                            "package_id": pk, "domain": domain}, 201)


site("victim", "victim.test")
w = install("modsecurity", "waf")
check(w["settings"]["mode"] == "detect" and attack() != "403", "starts by watching only")
st = admin.call("PUT", G + "/modsecurity", {"mode": "block", "disabled_rules": []}, 200)[1]
check(attack() == "403", "block mode refuses an attack")
site("later", "later.test")
check(os.path.exists("/etc/nginx/hostrix.d"), "websites can still be created while the web firewall blocks")
ev = admin.call("GET", G, None, 200)[1]["waf"]["events"]
check(ev and ev[0]["host"] == "victim.test" and ev[0]["blocked"], f"the finding is listed: {ev[:1]}")
check("topsecret" not in open("/var/log/hostrix-waf/audit.log").read(), "cookies are not written to the log")
victim = next(a for a in admin.call("GET", "/api/v1/accounts", None, 200)[1]["accounts"] if a["username"] == "victim")
dom = admin.call("GET", f"/api/v1/waf?account_id={victim['id']}", None, 200)[1]["domains"][0]["id"]
admin.call("PUT", f"/api/v1/domains/{dom}/waf", {"enabled": False}, 200)
check(attack() != "403", "a website switched off is not checked")
check(attack("later.test") == "403", "other websites still are")
check(attack("victim.test", "--request-target", "http://later.test/?q=<script>alert(1)</script>") == "403",
      "naming the switched-off website in the Host header does not skip the check")
admin.call("PUT", f"/api/v1/domains/{dom}/waf", {"enabled": True}, 200)
check(attack() == "403", "switched on again")
admin.call("PUT", G + "/modsecurity", {"mode": "off", "disabled_rules": []}, 200)
check(attack() != "403" and not os.path.exists("/etc/nginx/conf.d/10-hostrix-waf.conf"), "switched off")
check(sh("nginx", "-t").returncode == 0, "nginx is healthy")

print("== switching the firewall off")
st = admin.call("PUT", FW, {**on, "enabled": False}, 200)[1]
check("policy drop" not in table() and "198.51.100.0/24" in table(), "ports are open again, blocks stay")
admin.call("DELETE", FW + "/blocks", {"cidr": "198.51.100.0/24"}, 200)
check(table() == "" and not os.path.exists("/etc/hostrix/firewall.nft"), "nothing left behind")
print("ALL PROTECTION CHECKS PASSED")
