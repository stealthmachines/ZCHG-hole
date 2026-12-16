#!/usr/bin/env python3
"""The exit through the mesh tunnel: a LAN device's TCP connection leaves from the exit node, and only to an address the sinkhole answered for.
Runs inside its own network namespace (unshare -Urn: no real root, nothing on the host changes): the home node's firewall REDIRECTs one client's connections to
203.0.113.0/24 to the tunnel listener (ZH_TUNNEL_TRANSPARENT=1), the exit node (ZH_TUNNEL_EXIT=1) dials them. The "upstream" the sinkhole asks is a fake on loopback.
  1. before the sinkhole has answered for 203.0.113.5, a connection to it is refused (a hardcoded address gets nowhere)
  2. after the sinkhole answered for a name -> 203.0.113.5: the connection works, bytes exact both ways, and the target saw the EXIT node, not the client
  3. an address the sinkhole never answered for stays refused even though it is the same network
"""
import os, sys, subprocess, time, tempfile, shutil, socket, struct, threading, hashlib, random
DAEMON = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon")
if os.environ.get("ZH_EXIT_NS") != "1":
    try: r = subprocess.run(["unshare", "-Urn", sys.executable, "-I", os.path.abspath(__file__), DAEMON], env=dict(os.environ, ZH_EXIT_NS="1"))
    except FileNotFoundError: print("SKIPPED (needs unshare)"); sys.exit(0)
    sys.exit(r.returncode)
fails = 0; nodes = []
def check(n, c):
    global fails; print(("PASS " if c else "FAIL ") + n); fails += (not c)
def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True)
    if r.returncode: print("FAILED:", " ".join(a), r.stderr.strip()); raise SystemExit(2)
sh("ip", "link", "set", "lo", "up")
for a in ("203.0.113.5", "203.0.113.6"): sh("ip", "addr", "add", a + "/32", "dev", "lo")
CLIENT = "127.0.0.77"; TUNPORT = 27499
sh("iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-s", CLIENT, "-d", "203.0.113.0/24", "-j", "REDIRECT", "--to-ports", str(TUNPORT))

seen_from = []
def echo(ls):
    while True:
        try: c, a = ls.accept()
        except OSError: return
        seen_from.append(a[0])
        def h(c):
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except OSError: pass
            c.close()
        threading.Thread(target=h, args=(c,), daemon=True).start()
EPORT = 27480
for a in ("203.0.113.5", "203.0.113.6"):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((a, EPORT)); ls.listen(8); threading.Thread(target=echo, args=(ls,), daemon=True).start()

up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); up.bind(("127.0.0.1", 0)); UPPORT = up.getsockname()[1]    # the fake "upstream": every name is 203.0.113.5
def fake_up():
    while True:
        try: q, a = up.recvfrom(1500)
        except OSError: return
        i = 12
        while q[i]: i += q[i] + 1
        i += 5
        r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:i] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04" + socket.inet_aton("203.0.113.5")
        up.sendto(r, a)
threading.Thread(target=fake_up, daemon=True).start()

def start(ip, http, dns, peer, extra):
    d = tempfile.mkdtemp(prefix="zh-exit-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="exit-secret", LN_HTTP_PORT=str(http), LN_BIND=ip, ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip,
               ZH_UPSTREAMS="127.0.0.1:%d" % UPPORT, ZH_ADMIN_TOKEN="exit-token-0123456789", ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(http), ZH_SYNC_INTERVAL="3600", ZH_TUNNEL="1", ZH_TUNNEL_DEBUG="1")
    env.update(extra)
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w")); nodes.append((p, d))

def ask(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00\x00\x01\x00\x01"
    s.sendto(q, ("127.0.0.37", 27402)); r = s.recv(1500); s.close(); return r

def through(dst, data, wait=15):
    s = socket.socket(); s.bind((CLIENT, 0)); s.settimeout(wait)
    try: s.connect((dst, EPORT))
    except OSError: return None
    out = bytearray()
    def rd():
        try:
            while len(out) < len(data):
                c = s.recv(65536)
                if not c: break
                out.extend(c)
        except Exception: pass
    t = threading.Thread(target=rd); t.start()
    try: s.sendall(data)
    except OSError: pass
    t.join(wait + 2); s.close(); return bytes(out)

try:
    start("127.0.0.38", 27401, 27412, "127.0.0.37", {"ZH_TUNNEL_EXIT": "1", "ZH_HDGL_UPSTREAM": "1", "ZH_TUNNEL_NAT_PEERS": "127.0.0.37"})
    start("127.0.0.37", 27401, 27402, "127.0.0.38", {"ZH_TUNNEL_LISTEN": "127.0.0.1:%d" % TUNPORT, "ZH_TUNNEL_PEER": "127.0.0.38", "ZH_TUNNEL_TRANSPARENT": "1", "ZH_TUNNEL_PULL": "1", "ZH_UPSTREAMS": "hdgl://127.0.0.38", "ZH_ITERATIVE": "0"})
    time.sleep(1.5)
    rnd = random.Random(9); data = bytes(rnd.randrange(256) for _ in range(20000)) + b"hello hello hello hello " * 500
    got = through("203.0.113.5", b"x" * 128, wait=4)
    check("1. no answer given yet: the connection to 203.0.113.5 gets nothing through (%r)" % (got,), not got and not seen_from)
    r = ask("example.test")
    check("   the sinkhole answered 203.0.113.5 for a name, resolved by the exit node over the cluster, never by the home node", r[3] & 15 == 0 and socket.inet_aton("203.0.113.5") in r)
    time.sleep(0.3)
    t0 = time.time(); got = through("203.0.113.5", data)
    check("2. after the answer: %d bytes through the exit and back exact (%.2f s)" % (len(data), time.time() - t0), got is not None and hashlib.sha256(got).digest() == hashlib.sha256(data).digest())
    check("   the target saw the exit node, not the client (%s)" % seen_from, bool(seen_from) and CLIENT not in seen_from)
    n = len(seen_from)
    got = through("203.0.113.6", b"y" * 128, wait=4)
    check("3. 203.0.113.6, never answered for: refused (%r)" % (got,), not got and len(seen_from) == n)
    N = 150; res = [None] * N
    def one(i):
        res[i] = through("203.0.113.5", bytes([i]) * 3000 + b"conn %d" % i)
    t0 = time.time(); ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
    [t.start() for t in ts]; [t.join(60) for t in ts]
    ok = sum(1 for i in range(N) if res[i] == bytes([i]) * 3000 + b"conn %d" % i)
    rss = []
    for p, d in nodes:
        for l in open("/proc/%d/status" % p.pid):
            if l.startswith("VmHWM"): rss.append(l.split()[1] + " kB")
    check("4. %d connections at once, all exact: %d (%.2f s); peak memory home/exit: %s" % (N, ok, time.time() - t0, rss[::-1]), ok == N)
    def abort(i):
        a = socket.socket(); a.bind((CLIENT, 0))
        try: a.connect(("203.0.113.5", EPORT))
        except OSError: return
        try: a.sendall(os.urandom(40000))
        except OSError: pass
        a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); a.close()
    ts = [threading.Thread(target=abort, args=(i,)) for i in range(20)]
    [t.start() for t in ts]; [t.join(30) for t in ts]
    t0 = time.time(); ok5 = False; probe = data[:5000]
    while time.time() - t0 < 40 and not ok5: ok5 = through("203.0.113.5", probe, wait=10) == probe
    check("5. 20 connections torn down in the middle: a new one still works (%.1f s)" % (time.time() - t0), ok5)
    ok6 = all(through("203.0.113.5", probe, wait=10) == probe for _ in range(5))
    check("6. and the next five too", ok6)
    for p, d in nodes: print("   (%s: %d genome restart(s))" % (d.split("-")[-1], open(d + "/e").read().count("shared genome with a peer starts again")))
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-1800:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
