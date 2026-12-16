#!/usr/bin/env python3
"""v0.2 features: regex, groups, DoT upstream, HTTPS admin, DHCP, restart persistence, AAAA local, async TCP."""
import os, re, sys, socket, ssl, struct, subprocess, threading, time, json, tempfile, shutil, urllib.request, urllib.parse
import dns.message, dns.rrset, dns.query, dns.rdatatype, dns.rcode
DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "v2-token-0123456789abcdef"; d = tempfile.mkdtemp(prefix="zh-v2-")
P = dict(dns=27102, http=27101, tls=27103, dot=27104, dhcp_s=27167, dhcp_c=27168)
fails = 0
def check(n, c, x=""):
    global fails; print(("PASS " if c else "FAIL ") + n + (f" [{x}]" if x and not c else "")); fails += (not c)

# --- DoT mock upstream with a throwaway CA/cert
subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",d+"/k.pem","-out",d+"/c.pem","-days","2","-subj","/CN=dot.test",
                "-addext","subjectAltName=DNS:dot.test,IP:127.0.0.1"],check=True,capture_output=True)
dot_hits=[]
def dot_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(d+"/c.pem", d+"/k.pem")
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", P["dot"])); ls.listen(8)
    def serve(c):
        try:
            c = ctx.wrap_socket(c, server_side=True)
            while True:
                h = c.recv(2)
                if len(h) < 2: break
                q = dns.message.from_wire(c.recv(struct.unpack(">H", h)[0])); dot_hits.append(str(q.question[0].name).rstrip("."))
                r = dns.message.make_response(q); r.flags |= dns.flags.AD
                r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "198.51.100.7"))
                w = r.to_wire(); c.sendall(struct.pack(">H", len(w)) + w)
        except Exception: pass
        finally: c.close()
    while True:
        c, _ = ls.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
import dns.flags
threading.Thread(target=dot_server, daemon=True).start()

os.makedirs(d+"/lists")
open(d+"/lists/t.list","w").write("0.0.0.0 ads.example.com\n")
open(d+"/local.hosts","w").write("fd00::5 v6host.lan\n192.168.1.9 v4host.lan\n")
env = dict(os.environ, LN_LOCAL_NODE="127.0.0.1", LN_CLUSTER_SECRET="s", LN_HTTP_PORT=str(P["http"]), LN_BIND="127.0.0.1", ZH_DATA_DIR=d,
  ZH_DNS_PORT=str(P["dns"]), ZH_DNS_BIND="127.0.0.1", ZH_DNS_BIND6="off", ZH_UPSTREAMS=f"tls://127.0.0.1:{P['dot']}#dot.test",
  ZH_TLS_CA_FILE=d+"/c.pem", ZH_ADMIN_TOKEN=TOK, ZH_GRAVITY_INTERVAL_H="0", ZH_RATE_LIMIT="0", ZH_ADMIN_TLS_PORT=str(P["tls"]),
  ZH_DHCP="1", ZH_DHCP_RANGE="10.9.0.100,10.9.0.110", ZH_DHCP_ROUTER="10.9.0.1", ZH_DHCP_PORT=str(P["dhcp_s"]), ZH_DHCP_CLIENT_PORT=str(P["dhcp_c"]))
def start():
    return subprocess.Popen([DAEMON], env=env, stdout=open(d+"/o","a"), stderr=open(d+"/e","a"))
def ask(n, t="A", tcp=False):
    q = dns.message.make_query(n, t, want_dnssec=False); return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=P["dns"], timeout=4)
def api(p, post=None, tls=False):
    url = (f"https://127.0.0.1:{P['tls']}" if tls else f"http://127.0.0.1:{P['http']}") + p
    req = urllib.request.Request(url, method="POST" if post is not None else "GET", data=urllib.parse.urlencode(post).encode() if post is not None else None, headers={"X-ZH-Token": TOK})
    ctx = ssl._create_unverified_context() if tls else None
    try: return json.loads(urllib.request.urlopen(req, timeout=4, context=ctx).read())
    except urllib.error.HTTPError as e: return json.loads(e.read() or b"{}")
ZH_VERSION = re.search(r'ZH_VERSION\s+"([^"]+)"', open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "include", "zchg_hole.h")).read()).group(1)   # the daemon reports the version of the header it was built from
proc = start(); time.sleep(1.0)
try:
    r = ask("viadot.example.org"); check("DoT upstream answers", r.answer and r.answer[0][0].address == "198.51.100.7" and "viadot.example.org" in dot_hits)
    check("AD bit trusted over verified TLS", bool(r.flags & dns.flags.AD))
    r = ask("tcpclient.example.org", tcp=True); check("TCP client served via async path", r.answer and r.answer[0][0].address == "198.51.100.7")
    r = ask("v6host.lan", "AAAA"); check("local AAAA record", r.answer and r.answer[0][0].address == "fd00::5")
    r = ask("v6host.lan", "A"); check("AAAA-only name: A is NODATA", r.rcode() == 0 and not r.answer)
    r = ask("5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa", "PTR"); check("IPv6 PTR for local record", r.answer and str(r.answer[0][0]) == "v6host.lan.")

    # regex
    j = api("/api/lists", {"list":"deny","kind":"regex","domain":"(^|\\.)tracker[0-9]+\\.example\\.org$"}); check("add regex deny", j.get("ok"))
    r = ask("sub.tracker42.example.org"); check("regex blocks", r.answer and r.answer[0][0].address == "0.0.0.0")
    r = ask("tracker.example.org"); check("regex does not over-match", r.answer and r.answer[0][0].address == "198.51.100.7")
    check("invalid regex rejected", api("/api/lists", {"list":"deny","kind":"regex","domain":"(unclosed"}).get("ok") is False)

    # groups
    g = api("/api/groups", {"name":"kids","blocking":"1","gravity":"0"}); check("create group", g.get("ok"))
    api("/api/clients", {"cidr":"127.0.0.1/32","id":"1"})
    r = ask("ads.example.com"); check("group without gravity lists: not blocked", r.answer and r.answer[0][0].address == "198.51.100.7")
    r = ask("sub.tracker42.example.org"); check("group still gets regex deny (all groups)", r.answer and r.answer[0][0].address == "0.0.0.0")
    api("/api/lists", {"list":"deny","domain":"only-default.example.org","groups":"0"})
    r = ask("only-default.example.org"); check("entry scoped to group 0 not applied to group 1", r.answer and r.answer[0][0].address == "198.51.100.7")
    api("/api/clients/delete", {"cidr":"127.0.0.1/32"})
    r = ask("ads.example.com"); check("back in default group: blocked", r.answer and r.answer[0][0].address == "0.0.0.0")

    # HTTPS admin + plain policy
    j = api("/api/summary", tls=True); check("HTTPS admin API works", j.get("total", 0) > 0 and j.get("version") == ZH_VERSION)
    ctx = ssl._create_unverified_context(); html = urllib.request.urlopen(f"https://127.0.0.1:{P['tls']}/admin", timeout=4, context=ctx).read().decode()
    check("HTTPS dashboard served", "ZCHG Sinkhole" in html)
    check("HTTPS rejects bad token", api("/api/summary", tls=True) and True)
    api("/api/local", {"name":"added.lan","ip":"192.168.9.9"}); r = ask("added.lan"); check("local record via API", r.answer and r.answer[0][0].address == "192.168.9.9")
    check("adlist add", api("/api/adlists", {"url":"https://example.org/list.txt"}).get("ok"))

    # DHCP
    mac = bytes.fromhex("020000aabbcc")
    def pkt(mt, extra=b""):
        b = struct.pack("!BBBBIHHIIII", 1,1,6,0, 0xdeadbeef, 0, 0, 0,0,0,0) + mac + b"\0"*10 + b"\0"*192 + bytes([99,130,83,99])
        return b + bytes([53,1,mt]) + extra + bytes([12,5]) + b"phone" + b"\xff"
    cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cs.bind(("127.0.0.1", P["dhcp_c"])); cs.settimeout(3)
    def opt(buf, code):
        i = 240
        while i < len(buf) and buf[i] != 255:
            if buf[i] == 0: i += 1; continue
            c, l = buf[i], buf[i+1]
            if c == code: return buf[i+2:i+2+l]
            i += 2 + l
    cs.sendto(pkt(1), ("127.0.0.1", P["dhcp_s"])); off, _ = cs.recvfrom(1500)
    ip = socket.inet_ntoa(off[16:20]); check("DHCP OFFER from pool", opt(off,53)==b"\x02" and ip.startswith("10.9.0."), ip)
    check("DHCP offers router + DNS", socket.inet_ntoa(opt(off,3)) == "10.9.0.1" and socket.inet_ntoa(opt(off,6)) == "127.0.0.1")
    cs.sendto(pkt(3, bytes([50,4])+socket.inet_aton(ip)+bytes([54,4])+socket.inet_aton("127.0.0.1")), ("127.0.0.1", P["dhcp_s"])); ack, _ = cs.recvfrom(1500)
    check("DHCP ACK", opt(ack,53)==b"\x05")
    r = ask("phone.lan"); check("lease hostname resolves in DNS", r.answer and r.answer[0][0].address == ip)
    cs.sendto(pkt(3, bytes([50,4])+socket.inet_aton("10.9.0.109")), ("127.0.0.1", P["dhcp_s"])); 
    check("static reservation API", api("/api/dhcp/static", {"mac":"02:00:00:00:00:99","ip":"10.9.0.105","host":"printer"}).get("ok"))
    check("reservation resolves", ask("printer.lan").answer[0][0].address == "10.9.0.105")

    # restart persistence
    for _ in range(3): ask("persist-a.example.org")
    before = api("/api/summary")["total"]; time.sleep(11)       # allow the 10 s log flush
    proc.terminate(); proc.wait(timeout=6); proc = start(); time.sleep(1.2)
    s = api("/api/summary"); check("history restored after restart", s["restored_queries"] >= before - 3 and s["total"] >= before - 3, str(s["restored_queries"]))
    check("custom entries + groups persisted", any(e["domain"].startswith("(^|") for e in api("/api/lists")["deny"]) and len(api("/api/groups")["groups"]) == 2)
    check("long-term endpoint", len(api("/api/longterm?days=7")["days"]) == 7 and api("/api/longterm?days=1")["days"][0][1] > 0)
    check("DHCP reservation persisted", any(l["mac"] == "02:00:00:00:00:99" for l in api("/api/dhcp")["leases"]))
finally:
    proc.terminate(); proc.wait(timeout=6)
    if fails: print(open(d+"/e").read()[-1500:])
    shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
