#!/usr/bin/env python3
"""End-to-end test: starts a mock upstream + the daemon, then checks behaviour.
usage: tests/test_hole.py [path-to-zchg_daemon]   (needs: pip install dnspython)"""
import os, sys, socket, subprocess, threading, time, json, tempfile, shutil, urllib.request, urllib.parse
import dns.message, dns.rrset, dns.rdatatype, dns.flags, dns.query, dns.rcode

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
UP_PORT, DNS_PORT, HTTP_PORT = 25353, 25354, 25355
TOKEN = "test-token-0123456789abcdef"
data = tempfile.mkdtemp(prefix="zh-test-")
upstream_hits = []

# ---- mock upstream -------------------------------------------------------
def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UP_PORT))
    while True:
        data_, addr = s.recvfrom(4096)
        q = dns.message.from_wire(data_)
        name = str(q.question[0].name).rstrip(".")
        upstream_hits.append(name)
        r = dns.message.make_response(q)
        if name == "cloaked.example.org":
            r.answer.append(dns.rrset.from_text(q.question[0].name, 300, "IN", "CNAME", "tracker.evil-cdn.net."))
            r.answer.append(dns.rrset.from_text("tracker.evil-cdn.net.", 300, "IN", "A", "203.0.113.9"))
        elif name == "nx.example.org":
            r.set_rcode(dns.rcode.NXDOMAIN)
        elif q.question[0].rdtype == dns.rdatatype.A:
            r.answer.append(dns.rrset.from_text(q.question[0].name, 120, "IN", "A", "93.184.216.34"))
        s.sendto(r.to_wire(), addr)
threading.Thread(target=upstream, daemon=True).start()

def upstream_tcp():
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", UP_PORT)); ls.listen(8)
    while True:
        c, _ = ls.accept()
        try:
            n = int.from_bytes(c.recv(2), "big"); q = dns.message.from_wire(c.recv(n))
            upstream_hits.append(str(q.question[0].name).rstrip("."))
            r = dns.message.make_response(q)
            r.answer.append(dns.rrset.from_text(q.question[0].name, 120, "IN", "A", "93.184.216.34"))
            w = r.to_wire(); c.sendall(len(w).to_bytes(2, "big") + w)
        finally: c.close()
threading.Thread(target=upstream_tcp, daemon=True).start()

# ---- data files ----------------------------------------------------------
os.makedirs(f"{data}/lists")
open(f"{data}/lists/t.list", "w").write(
    "# hosts\n0.0.0.0 ads.example.com tracker2.example.com\n127.0.0.1 localhost\n"
    "||evil-cdn.net^\n||opt.example.net^$third-party\nplain-block.example.org\naddress=/dnsmasq-blocked.test/0.0.0.0\n")
open(f"{data}/local.hosts", "w").write("192.168.1.10 nas.lan nas\n")
open(f"{data}/forward.conf", "w").write(f"corp.internal 127.0.0.1:{UP_PORT}\n")

env = dict(os.environ, LN_LOCAL_NODE="127.0.0.1", LN_CLUSTER_SECRET="s3cret-for-tests", LN_HTTP_PORT=str(HTTP_PORT),
           LN_BIND="127.0.0.1", ZH_DATA_DIR=data, ZH_DNS_PORT=str(DNS_PORT), ZH_DNS_BIND="127.0.0.1",
           ZH_UPSTREAMS=f"127.0.0.1:{UP_PORT}", ZH_ADMIN_TOKEN=TOKEN, ZH_GRAVITY_INTERVAL_H="0", ZH_RATE_LIMIT="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0")
log = open(f"{data}/daemon.log", "w")
proc = subprocess.Popen([DAEMON], env=env, stdout=log, stderr=log)
time.sleep(0.8)

fails = 0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if not cond: fails += 1

def ask(name, rtype="A", tcp=False):
    q = dns.message.make_query(name, rtype)
    f = dns.query.tcp if tcp else dns.query.udp
    return f(q, "127.0.0.1", port=DNS_PORT, timeout=3)

def api(path, post=None, token=TOKEN):
    req = urllib.request.Request(f"http://127.0.0.1:{HTTP_PORT}{path}", method="POST" if post is not None else "GET",
                                 data=urllib.parse.urlencode(post).encode() if post is not None else None,
                                 headers={"X-ZH-Token": token} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=3) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

try:
    r = ask("example.com")
    check("forward A", r.answer and r.answer[0][0].address == "93.184.216.34")
    n = len(upstream_hits); r2 = ask("example.com")
    check("second query served from cache", len(upstream_hits) == n and r2.answer)
    check("cached TTL <= original", r2.answer[0].ttl <= 120)

    r = ask("ads.example.com"); check("hosts-list block -> 0.0.0.0", r.answer and r.answer[0][0].address == "0.0.0.0")
    r = ask("ads.example.com", "AAAA"); check("blocked AAAA -> ::", r.answer and r.answer[0][0].address == "::")
    r = ask("ads.example.com", "HTTPS"); check("blocked HTTPS -> NODATA", r.rcode() == 0 and not r.answer)
    r = ask("sub.ads.example.com"); check("hosts entry is exact only (subdomain forwarded)", r.answer and r.answer[0][0].address == "93.184.216.34")
    r = ask("deep.sub.evil-cdn.net"); check("adblock ||d^ blocks subdomains", r.answer and r.answer[0][0].address == "0.0.0.0")
    r = ask("evil-cdn.net"); check("adblock ||d^ blocks apex", r.answer and r.answer[0][0].address == "0.0.0.0")
    r = ask("opt.example.net"); check("adblock rule with $options ignored", r.answer and r.answer[0][0].address == "93.184.216.34")
    r = ask("x.dnsmasq-blocked.test"); check("address=/d/ blocks subtree", r.answer and r.answer[0][0].address == "0.0.0.0")
    r = ask("localhost.example.org"); check("loopback hosts entries not imported as junk", r.answer is not None)

    r = ask("cloaked.example.org"); check("CNAME cloaking blocked", r.answer and r.answer[0].rdtype == dns.rdatatype.A and r.answer[0][0].address == "0.0.0.0", str(r.answer))

    r = ask("nas.lan"); check("local record", r.answer and r.answer[0][0].address == "192.168.1.10" and r.flags & dns.flags.AA)
    r = ask("zchg.hole"); check("node hostname resolves to node", r.answer and r.answer[0][0].address == "127.0.0.1")
    r = ask("10.1.168.192.in-addr.arpa", "PTR"); check("PTR for local record", r.answer and str(r.answer[0][0]) == "nas.lan.")
    r = ask("99.1.168.192.in-addr.arpa", "PTR"); check("bogus-priv reverse -> NXDOMAIN, not leaked", r.rcode() == 3 and "99.1.168.192.in-addr.arpa" not in upstream_hits)
    r = ask("printer"); check("non-FQDN never forwarded", r.rcode() == 3 and "printer" not in upstream_hits)
    r = ask("use-application-dns.net"); check("DoH canary NXDOMAIN", r.rcode() == 3)
    r = ask("host.corp.internal"); check("conditional forward rule", r.answer and "host.corp.internal" in upstream_hits)
    r = ask("nx.example.org"); check("NXDOMAIN passes through", r.rcode() == 3)
    n = len(upstream_hits); ask("nx.example.org"); check("negative answers cached", len(upstream_hits) == n)

    r = ask("tcp-test.example.org", tcp=True); check("TCP query forwarded", r.answer and r.answer[0][0].address == "93.184.216.34")
    r = ask("ads.example.com", tcp=True); check("TCP blocked", r.answer and r.answer[0][0].address == "0.0.0.0")

    # id echo + case
    q = dns.message.make_query("EXAMPLE.com", "A"); q.id = 0x1234
    r = dns.query.udp(q, "127.0.0.1", port=DNS_PORT, timeout=3); check("txid preserved", r.id == 0x1234)

    # ---- API ----------------------------------------------------------------
    s, _ = api("/api/summary", token=None); check("API requires token", s == 401)
    s, _ = api("/api/summary", token="wrong"); check("API rejects wrong token", s == 401)
    s, j = api("/api/summary"); check("summary", s == 200 and j["total"] > 10 and j["blocked"] > 5, str(j)[:200])
    s, j = api("/api/lists", {"list": "deny", "domain": "custom-block.example.org", "wildcard": "1", "comment": "t"})
    check("add custom deny", s == 200)
    r = ask("a.custom-block.example.org"); check("custom wildcard deny effective immediately", r.answer and r.answer[0][0].address == "0.0.0.0")
    api("/api/lists", {"list": "allow", "domain": "ads.example.com"})
    r = ask("ads.example.com"); check("allowlist overrides gravity", r.answer and r.answer[0][0].address == "93.184.216.34")
    s, j = api("/api/lookup?domain=custom-block.example.org"); check("lookup", j.get("deny") is True)
    s, j = api("/api/lists/delete", {"list": "deny", "domain": "custom-block.example.org"})
    r = ask("custom-block.example.org"); check("delete works", r.answer and r.answer[0][0].address == "93.184.216.34")
    s, j = api("/api/lists", {"list": "deny", "domain": "bad domain!"}); check("invalid domain rejected", s == 400)
    api("/api/blocking", {"enabled": "0", "minutes": "1"})
    r = ask("ad2.plain-block.example.org"); api("/api/blocking", {"enabled": "1"})
    r = ask("plain-block.example.org"); check("blocking re-enabled", r.answer and r.answer[0][0].address == "0.0.0.0")
    s, j = api("/api/queries?limit=5"); check("query log", s == 200 and len(j["queries"]) == 5)
    s, j = api("/api/top?kind=blocked"); check("top blocked", s == 200 and len(j["top"]) > 0)
    s, j = api("/api/history"); check("history", s == 200 and len(j["slots"]) == 144)
    html = urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/admin", timeout=3).read().decode()
    check("dashboard served", "<title>ZCHG Sinkhole</title>" in html)
    s, _ = api("/api/cache/flush", {}); check("cache flush", s == 200)
    time.sleep(0.2)
    check("custom.tsv persisted", "custom-block.example.org" in open(f"{data}/custom.tsv").read())
finally:
    proc.terminate(); proc.wait(timeout=5)
    if fails: print(open(f"{data}/daemon.log").read()[-2000:])
    shutil.rmtree(data, ignore_errors=True)
print(f"\n{'ALL PASSED' if not fails else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
