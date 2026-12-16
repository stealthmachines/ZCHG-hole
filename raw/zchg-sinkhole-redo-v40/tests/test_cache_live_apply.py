#!/usr/bin/env python3
"""Regression test for a real bug found via live field-testing on a Proxmox LXC:
switching resolution mode (a dashboard preset, or any direct /api/config edit to
ZH_ITERATIVE/ZH_DNSSEC/ZH_DNSSEC_TA/ZH_UPSTREAMS) must invalidate the query cache.

cache_get() in zh_dns.c is keyed on name+qtype+flags alone - it has no idea
whether the cached answer was produced by plain forwarding or by validated
root-hints iterative resolution, so without an explicit flush, a name that was
already resolved and cached under the OLD mode keeps being served, unchanged,
for up to its cached TTL after the switch - silently defeating the switch
(e.g. "hardened" DNSSEC mode never actually engaging for any name a client had
already looked up before the preset was applied). This is the same class of
bug as the stale-forwarder fail_or_retry() fix in iter_job_done(), just at the
cache layer instead of the retry layer, and it is what made the "Recursive +
DNSSEC (hardened)" preset look broken during live LXC testing even once both
ZH_ITERATIVE and ZH_DNSSEC were confirmed correctly persisted and live-applied.
"""
import os, sys, socket, struct, subprocess, threading, time, tempfile, shutil, urllib.request, urllib.parse, json
import dns.message, dns.query

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "cache-live-apply-token-0123456789"
d = tempfile.mkdtemp(prefix="zh-cache-live-")
P = dict(dns=27210, http=27211, fakeA=27212, fakeB=27213)
fails = 0
def check(n, c, x=""):
    global fails; print(("PASS " if c else "FAIL ") + n + (f" [{x}]" if x and not c else "")); fails += (not c)

# Two independent fake plain-UDP upstreams, each always answering with its own
# fixed A record and a long TTL (so a pass here can't be mistaken for natural
# TTL expiry - the record would still read as "fresh" from the client's view
# for the next hour either way).
def fake_upstream(port, ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    def serve():
        while True:
            try: data, addr = s.recvfrom(512)
            except OSError: return
            try:
                q = dns.message.from_wire(data)
                r = dns.message.make_response(q)
                r.answer.append(dns.rrset.from_text(q.question[0].name, 3600, "IN", "A", ip))
                s.sendto(r.to_wire(), addr)
            except Exception:
                pass
    threading.Thread(target=serve, daemon=True).start()
    return s
import dns.rrset
sockA = fake_upstream(P["fakeA"], "9.9.9.1")
sockB = fake_upstream(P["fakeB"], "9.9.9.2")

env = dict(os.environ, LN_LOCAL_NODE="127.0.0.1", LN_CLUSTER_SECRET="s", LN_HTTP_PORT=str(P["http"]), LN_BIND="127.0.0.1",
  ZH_DATA_DIR=d, ZH_DNS_PORT=str(P["dns"]), ZH_DNS_BIND="127.0.0.1", ZH_DNS_BIND6="off",
  ZH_UPSTREAMS=f"127.0.0.1:{P['fakeA']}#a", ZH_ITERATIVE="0", ZH_DNSSEC="0",
  ZH_ADMIN_TOKEN=TOK, ZH_GRAVITY_INTERVAL_H="0", ZH_RATE_LIMIT="0", ZH_ADMIN_TLS_PORT="0",
  # This test is the only one in the suite that calls /api/config, which
  # persists to ZH_ENV_FILE (default /etc/zchg-hole.env when unset) - keep
  # that confined to our own tmpdir, or it clobbers the real system file and
  # leaks ZH_ITERATIVE/ZH_UPSTREAMS state into every test that runs after
  # this one in the same `make test-hole` invocation (found the hard way).
  ZH_ENV_FILE=d+"/zchg-hole.env")

def start():
    return subprocess.Popen([DAEMON], env=env, stdout=open(d+"/o", "a"), stderr=open(d+"/e", "a"))
def ask(n, t="A"):
    q = dns.message.make_query(n, t, want_dnssec=True)
    return dns.query.udp(q, "127.0.0.1", port=P["dns"], timeout=4)
def api(p, post=None):
    req = urllib.request.Request(f"http://127.0.0.1:{P['http']}" + p, method="POST" if post is not None else "GET",
        data=urllib.parse.urlencode(post).encode() if post is not None else None, headers={"X-ZH-Token": TOK})
    try: return json.loads(urllib.request.urlopen(req, timeout=4).read())
    except urllib.error.HTTPError as e: return json.loads(e.read() or b"{}")

proc = start(); time.sleep(1.0)
try:
    r = ask("switchable.example.org")
    check("forwarding via upstream A caches an answer", r.answer and r.answer[0][0].address == "9.9.9.1")

    j = api("/api/config", {"key": "ZH_UPSTREAMS", "value": f"127.0.0.1:{P['fakeB']}#b"})
    check("live /api/config switch to upstream B applies", j.get("ok") is True and j.get("restart_required") is False, str(j))

    r = ask("switchable.example.org")
    check("switching ZH_UPSTREAMS flushes the cache (serves B's answer, not A's stale one)",
          r.answer and r.answer[0][0].address == "9.9.9.2", r.answer[0][0].address if r.answer else "no answer")

    # Same principle for the ZH_ITERATIVE/ZH_DNSSEC branch: a name cached while
    # plain-forwarding must not go on being served once the resolver is switched
    # to root-hints iterative mode. (Root hints are a hardcoded real-IANA
    # address table with no env override, so this sandbox can't complete a real
    # iterative resolution - but the cache MUST stop returning the stale
    # forwarder answer either way; a SERVFAIL/timeout here is the correct,
    # expected outcome for a fake, non-existent TLD once the switch is live.)
    r = ask("another.example.org")
    check("second name also caches under forwarding (via B)", r.answer and r.answer[0][0].address == "9.9.9.2")
    j = api("/api/config", {"key": "ZH_ITERATIVE", "value": "1"})
    check("live switch to iterative mode applies", j.get("ok") is True, str(j))
    r = ask("another.example.org")
    check("switching to iterative mode flushes the cache (stale forwarder answer is not replayed)",
          not (r.answer and r.answer[0][0].address == "9.9.9.2"),
          r.answer[0][0].address if r.answer else "no answer (expected - no real root-hint egress in this sandbox)")
finally:
    proc.terminate(); proc.wait(timeout=6)
    if fails: print(open(d+"/e").read()[-1500:])
    sockA.close(); sockB.close()
    shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
