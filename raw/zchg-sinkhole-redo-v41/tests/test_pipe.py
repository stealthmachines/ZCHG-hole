#!/usr/bin/env python3
"""Two daemons with the hybrid pipe on (loopback aliases 127.0.0.32 / 127.0.0.33): cluster frames (list sync) must travel on the pipe, and must still arrive
when the pipe is lost (HTTP fallback). Also: a third daemon with a different cluster secret never gets a session."""
import os, sys, subprocess, time, json, tempfile, shutil, urllib.request, urllib.parse

def until(cond, limit=25.0):
    end = time.time() + limit
    while time.time() < end:
        try:
            if cond(): return True
        except Exception: pass
        time.sleep(0.25)
    try: return cond()
    except Exception: return False
DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "pipe-token-0123456789"
nodes = []
def start(ip, http, dns, peer, peer_http, secret="pipe-secret", pipe="1"):
    d = tempfile.mkdtemp(prefix="zh-pipe-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET=secret, LN_HTTP_PORT=str(http), LN_BIND=ip,
               ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip, ZH_UPSTREAMS="127.0.0.1:1", ZH_ADMIN_TOKEN=TOK, ZH_PIPE=pipe, ZH_PIPE_DIR=d + "/pipe",
               ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1", ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="5")
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w"))
    nodes.append((p, d)); return ip, http, p
def api(node, path, post=None):
    ip, port = node[0], node[1]
    req = urllib.request.Request(f"http://{ip}:{port}{path}", method="POST" if post is not None else "GET",
        data=urllib.parse.urlencode(post).encode() if post is not None else None, headers={"X-ZH-Token": TOK})
    return json.loads(urllib.request.urlopen(req, timeout=3).read())
fails = 0
def check(n, c):
    global fails; print(("PASS " if c else "FAIL ") + n); fails += (not c)
try:
    A = start("127.0.0.32", 27101, 27102, "127.0.0.33", 27111)
    B = start("127.0.0.33", 27111, 27112, "127.0.0.32", 27101)
    check("sessions come up both ways", until(lambda: api(A, "/api/peers")["pipe"]["up"] == ["127.0.0.33"] and api(B, "/api/peers")["pipe"]["up"] == ["127.0.0.32"]))
    api(A, "/api/lists", {"list": "deny", "domain": "piped.example.org", "comment": "over the pipe"})
    check("A -> B: list entry arrives", until(lambda: any(e["domain"] == "piped.example.org" and e["comment"] == "over the pipe" for e in api(B, "/api/lists")["deny"])))
    pa, pb = api(A, "/api/peers")["pipe"], api(B, "/api/peers")["pipe"]
    check("it went on the pipe (A sent %d messages, B received %d)" % (pa["msgs_out"], pb["msgs_in"]), pa["msgs_out"] > 0 and pb["msgs_in"] > 0)
    for i in range(60): api(B, "/api/lists", {"list": "allow", "domain": "n%d.example.org" % i, "comment": "x" * 40})
    check("B -> A: 60 more entries arrive", until(lambda: sum(1 for e in api(A, "/api/lists")["allow"] if e["domain"].startswith("n")) == 60))
    api(A, "/api/lists/delete", {"list": "deny", "domain": "piped.example.org"})
    check("a delete propagates", until(lambda: not any(e["domain"] == "piped.example.org" for e in api(B, "/api/lists")["deny"])))
    # the other secret: no session, ever
    C = start("127.0.0.34", 27121, 27122, "127.0.0.32", 27101, secret="a-different-secret")
    time.sleep(6)
    check("a node with another cluster secret gets no session", api(C, "/api/peers")["pipe"]["up"] == [] and "127.0.0.34" not in api(A, "/api/peers")["pipe"]["up"])
    # lose the pipe on B: the HTTP path still carries everything
    B[2].terminate(); B[2].wait(timeout=5)
    B2 = start("127.0.0.33", 27111, 27112, "127.0.0.32", 27101, pipe="0")
    api(A, "/api/lists", {"list": "deny", "domain": "fallback.example.org", "comment": "by http"})
    check("pipe lost: the entry still arrives by HTTP", until(lambda: any(e["domain"] == "fallback.example.org" for e in api(B2, "/api/lists")["deny"]), 40))
finally:
    for p, d, *_ in [(n[0], n[1]) for n in nodes]:
        try: p.terminate(); p.wait(timeout=5)
        except Exception: pass
        if fails: print(open(d + "/e").read()[-900:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
