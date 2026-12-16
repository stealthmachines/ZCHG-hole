#!/usr/bin/env python3
"""Two-node sync test (uses loopback aliases 127.0.0.2 / 127.0.0.3)."""
import os, sys, subprocess, time, json, tempfile, shutil, urllib.request, urllib.parse

def until(cond, limit=20.0):
    """poll instead of a fixed sleep: a loaded machine syncs late, a quiet one early; either way the check sees the result"""
    end = time.time() + limit
    while time.time() < end:
        if cond(): return True
        time.sleep(0.25)
    return cond()
DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "sync-token-0123456789"
nodes = []
def start(ip, http, dns, peer, peer_http):
    d = tempfile.mkdtemp(prefix="zh-sync-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="shared-secret", LN_HTTP_PORT=str(http), LN_BIND=ip,
               ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip, ZH_UPSTREAMS="127.0.0.1:1", ZH_ADMIN_TOKEN=TOK,
               ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1", ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="5")
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w"))
    nodes.append((p, d)); return ip, http
def api(node, path, post=None):
    ip, port = node
    req = urllib.request.Request(f"http://{ip}:{port}{path}", method="POST" if post is not None else "GET",
        data=urllib.parse.urlencode(post).encode() if post is not None else None, headers={"X-ZH-Token": TOK})
    return json.loads(urllib.request.urlopen(req, timeout=3).read())
fails = 0
def check(n, c):
    global fails; print(("PASS " if c else "FAIL ") + n); fails += (not c)
try:
    A = start("127.0.0.2", 27001, 27002, "127.0.0.3", 27011)
    B = start("127.0.0.3", 27011, 27012, "127.0.0.2", 27001)
    time.sleep(0.8)
    api(A, "/api/lists", {"list": "deny", "domain": "synced.example.org", "comment": "from A"})
    check("A -> B: entry replicated after change", until(lambda: any(e["domain"] == "synced.example.org" and e["comment"] == "from A" for e in api(B, "/api/lists")["deny"])))
    api(B, "/api/lists", {"list": "allow", "domain": "ok.example.org", "wildcard": "1"})
    check("B -> A: allow entry replicated", until(lambda: any(e["domain"] == "ok.example.org" and e["wildcard"] for e in api(A, "/api/lists")["allow"])))
    api(A, "/api/lists/delete", {"list": "deny", "domain": "synced.example.org"})
    check("delete propagates (tombstone) and is not resurrected", until(lambda: not any(e["domain"] == "synced.example.org" for e in api(B, "/api/lists")["deny"])))
    time.sleep(5.5)   # one anti-entropy cycle
    check("still deleted after full-sync cycle", not any(e["domain"] == "synced.example.org" for e in api(A, "/api/lists")["deny"]))
    p = api(A, "/api/peers"); check("peer stats", p["pushed"] > 0 and p["peers"] == ["127.0.0.3"])
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-800:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
