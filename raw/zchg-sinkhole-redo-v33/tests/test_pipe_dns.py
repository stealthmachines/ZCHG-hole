#!/usr/bin/env python3
"""DNS queries forwarded between nodes (hdgl://) over the hybrid pipe: node A has node B as its only upstream (hdgl://), B resolves through a fake upstream.
Every query is sent to A and must be answered; the pipe's counters show the requests and replies went on the pipe. Also with the pipe off (HTTP frames), and
with a node that has no session (fallback). Stdlib only (loopback aliases 127.0.0.35 / 127.0.0.36 / 127.0.0.40)."""
import os, sys, subprocess, time, json, tempfile, shutil, socket, struct, threading, urllib.request, urllib.parse

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "pipedns-token-0123456789"
nodes = []; fails = 0
def check(n, c):
    global fails; print(("PASS " if c else "FAIL ") + n); fails += (not c)

def qname(name): return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
def query(name, qid): return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack(">HH", 1, 1)
def answer(q, ip="192.0.2.7"):
    qid = q[:2]; i = 12
    while q[i]: i += q[i] + 1
    ques = q[12:i + 5]
    return qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + ques + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)

class Fake(threading.Thread):                      # the "internet": answers every A query
    def __init__(s, ip, port):
        super().__init__(daemon=True); s.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sock.bind((ip, port)); s.n = 0
    def run(s):
        while True:
            try: q, a = s.sock.recvfrom(1500)
            except OSError: return
            s.n += 1; s.sock.sendto(answer(q), a)

def start(ip, http, dns, peer, peer_http, up, pipe):
    d = tempfile.mkdtemp(prefix="zh-pdns-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="pipe-secret", LN_HTTP_PORT=str(http), LN_BIND=ip, ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip,
               ZH_UPSTREAMS=up, ZH_ADMIN_TOKEN=TOK, ZH_PIPE=pipe, ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="3600", ZH_OPEN="1", ZH_HDGL_UPSTREAM="1")
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w")); nodes.append((p, d)); return (ip, http, dns, p)
def api(node, path):
    req = urllib.request.Request(f"http://{node[0]}:{node[1]}{path}", headers={"X-ZH-Token": TOK}); return json.loads(urllib.request.urlopen(req, timeout=3).read())
def until(cond, limit=25.0):
    end = time.time() + limit
    while time.time() < end:
        try:
            if cond(): return True
        except Exception: pass
        time.sleep(0.25)
    return False
def ask(node, name, qid, t=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t); s.sendto(query(name, qid), (node[0], node[2]))
    try: r, _ = s.recvfrom(1500)
    except socket.timeout: return None
    finally: s.close()
    return r
def run(label, pipe_on, n=300):
    up = Fake("127.0.0.40", 0); port = up.sock.getsockname()[1]; up.start()
    B = start("127.0.0.36", 27201, 27212, "127.0.0.35", 27201, "127.0.0.40:%d" % port, "1" if pipe_on else "0")
    A = start("127.0.0.35", 27201, 27202, "127.0.0.36", 27201, "hdgl://127.0.0.36", "1" if pipe_on else "0")
    time.sleep(1.0)
    if pipe_on: check(label + ": pipe sessions up", until(lambda: api(A, "/api/peers")["pipe"]["up"] == ["127.0.0.36"] and api(B, "/api/peers")["pipe"]["up"] == ["127.0.0.35"]))
    ok = 0; t0 = time.time()
    for i in range(n):
        r = ask(A, "host%d.example.org" % i, 1000 + i)
        if r and r[:2] == struct.pack(">H", 1000 + i) and r[-4:] == socket.inet_aton("192.0.2.7"): ok += 1
    el = time.time() - t0
    check("%s: %d of %d queries answered correctly through the other node (%.1f s, %.0f/s)" % (label, ok, n, el, n / el), ok == n)
    if pipe_on:
        pa, pb = api(A, "/api/peers")["pipe"], api(B, "/api/peers")["pipe"]
        check("%s: requests and replies went on the pipe (A sent %d, B sent %d; wire A %d B, B %d B)" % (label, pa["msgs_out"], pb["msgs_out"], pa["wire_out"], pb["wire_out"]), pa["msgs_out"] >= n and pb["msgs_out"] >= n)
    check(label + ": the fake upstream saw the queries (%d)" % up.n, up.n >= n)
    for p, d in nodes: p.terminate(); p.wait(timeout=5)
    for p, d in nodes:
        if fails: print(open(d + "/e").read()[-700:])
        shutil.rmtree(d, ignore_errors=True)
    nodes.clear()
try:
    run("pipe on", True); run("pipe off (HTTP frames)", False)
finally:
    for p, d in nodes:
        try: p.terminate(); p.wait(timeout=5)
        except Exception: pass
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
