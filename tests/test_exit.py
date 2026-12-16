#!/usr/bin/env python3
"""The exit through the mesh tunnel: a LAN device's TCP connection leaves from the exit node, and only to an address the sinkhole answered for.
Runs inside its own network namespace (unshare -Urn: no real root, nothing on the host changes): the home node's firewall REDIRECTs one client's connections to
203.0.113.0/24 to the tunnel listener (ZH_TUNNEL_TRANSPARENT=1), the exit node (ZH_TUNNEL_EXIT=1) dials them. The "upstream" the sinkhole asks is a fake on loopback.
  1. before the sinkhole has answered for 203.0.113.5, a connection to it is refused (a hardcoded address gets nowhere)
  2. after the sinkhole answered for a name -> 203.0.113.5: the connection works, bytes exact both ways, and the target saw the EXIT node, not the client
  3. an address the sinkhole never answered for stays refused even though it is the same network
  11. IPv6 (ZH_TUNNEL_V6=1): the same three, for a 2606:4700:4700::/48 address given out as an AAAA record, through the [::] listener
"""
import re, os, sys, subprocess, time, tempfile, shutil, socket, struct, threading, hashlib, random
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
for a in ("2606:4700:4700::5", "2606:4700:4700::6", "fd00::77"): sh("ip", "addr", "add", a + "/128", "dev", "lo", "nodad")
CLIENT = "127.0.0.77"; TUNPORT = 27499
CLIENT6 = "fd00::77"
sh("ip6tables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-s", CLIENT6, "-d", "2606:4700:4700::/48", "-j", "REDIRECT", "--to-ports", str(TUNPORT))
sh("iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-s", CLIENT, "-d", "203.0.113.0/24", "-j", "REDIRECT", "--to-ports", str(TUNPORT))
if os.environ.get("ZH_CONVERGE_TEST"):      # home reaches the exit from an address it does not claim (a NAT): the exit must admit it by the lock, not by the address
    sh("iptables", "-t", "nat", "-A", "POSTROUTING", "-p", "tcp", "-s", "127.0.0.37", "-d", "127.0.0.38", "-j", "SNAT", "--to-source", "127.0.0.55")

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
for a in ("203.0.113.5", "203.0.113.6", "2606:4700:4700::5", "2606:4700:4700::6"):
    ls = socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((a, EPORT)); ls.listen(8); threading.Thread(target=echo, args=(ls,), daemon=True).start()

up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); up.bind(("127.0.0.1", 0)); UPPORT = up.getsockname()[1]    # the fake "upstream": every name is 203.0.113.5
def fake_up():
    while True:
        try: q, a = up.recvfrom(1500)
        except OSError: return
        i = 12
        while q[i]: i += q[i] + 1
        i += 5
        if q[i - 4:i - 2] == b"\x00\x1c":      # AAAA: 2606:4700:4700::5
            r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:i] + b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x01\x2c\x00\x10" + socket.inet_pton(socket.AF_INET6, "2606:4700:4700::5")
        else:
            r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:i] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04" + socket.inet_aton("203.0.113.5")
        up.sendto(r, a)
threading.Thread(target=fake_up, daemon=True).start()

seen = {"http": 0, "seal": 0, "readable": 0, "bytes": 0}
if os.environ.get("ZH_SEAL_TEST"):      # watch the wire between the nodes: nothing on the HTTP port, and nothing readable on the seal port
    def sniff():
        raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); raw.bind(("lo", 0))
        while True:
            pk = raw.recv(65535)
            if len(pk) < 54 or pk[12:14] != b"\x08\x00" or pk[23] != 6: continue
            ihl = (pk[14] & 15) * 4; tcp = 14 + ihl; sp, dp = struct.unpack(">HH", pk[tcp:tcp + 4]); doff = (pk[tcp + 12] >> 4) * 4; pay = pk[tcp + doff:]
            if not pay: continue
            if 27401 in (sp, dp) and pk[26:30] != pk[30:34]: seen["http"] += 1        # between two addresses; a node's own relay hop to its own HTTP port has the same address on both ends
            if 27481 in (sp, dp):
                seen["seal"] += 1; seen["bytes"] += len(pay)
                if any(m in pay for m in (b"POST ", b"HTTP/1.", b"zchg://", b"Content-")): seen["readable"] += 1
    threading.Thread(target=sniff, daemon=True).start()

def start(ip, http, dns, peer, extra):
    d = tempfile.mkdtemp(prefix="zh-exit-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="exit-secret", LN_HTTP_PORT=str(http), LN_BIND=ip, ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip,
               ZH_UPSTREAMS="127.0.0.1:%d" % UPPORT, ZH_ADMIN_TOKEN="exit-token-0123456789", ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(http), ZH_SYNC_INTERVAL="3600", ZH_TUNNEL="1", ZH_TUNNEL_DEBUG="1")
    env.update(extra)
    if os.environ.get("ZH_SEAL_TEST"): env.update(ZH_SEAL="1", ZH_SEAL_PORT="27481")
    if os.environ.get("ZH_CONVERGE_TEST"): env.update(ZH_CONVERGE="1", ZH_CONCEAL="1", ZH_CONCEAL_MS="100", ZH_CONCEAL_BYTES="900")
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w")); nodes.append((p, d))

def ask(name, qt=1):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", qt, 1)
    s.sendto(q, ("127.0.0.37", 27402)); r = s.recv(1500); s.close(); return r

def through(dst, data, wait=15):
    v6 = ":" in dst
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET); s.bind(((CLIENT6 if v6 else CLIENT, 0))); s.settimeout(wait)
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
    start("127.0.0.38", 27401, 27412, "127.0.0.37", {"ZH_TUNNEL_EXIT": "1", "ZH_HDGL_UPSTREAM": "1", **({} if os.environ.get("ZH_CONVERGE_TEST") else {"ZH_TUNNEL_NAT_PEERS": "127.0.0.37"})})
    start("127.0.0.37", 27401, 27402, "127.0.0.38", {"ZH_TUNNEL_LISTEN": "127.0.0.1:%d" % TUNPORT, "ZH_TUNNEL_PEER": "127.0.0.38", "ZH_TUNNEL_TRANSPARENT": "1", "ZH_TUNNEL_V6": "1", "ZH_TUNNEL_PULL": "1", "ZH_UPSTREAMS": "hdgl://127.0.0.38", "ZH_ITERATIVE": "0"})
    time.sleep(1.5)
    if os.environ.get("ZH_CONVERGE_TEST"):
        t0 = time.time()
        while time.time() - t0 < 40 and not all("converge: LOCKED" in open(d + "/e").read() for p, d in nodes): time.sleep(0.5)
        logs = [open(d + "/e").read() for p, d in nodes]
        check("0. the two nodes lock on a converged digest without any list of identities (%.1f s)" % (time.time() - t0), all("converge: LOCKED" in l for l in logs))
        digs = [re.findall(r"LOCKED with [0-9.]+ \(hamming (\d), digest ([0-9a-f]{8})", l) for l in logs]
        hd = bin(int(digs[0][-1][1], 16) ^ int(digs[1][-1][1], 16)).count("1") if all(digs) else 99
        check("   the digests are within Hamming 3 of each other (%d bits apart: %s)" % (hd, [x[-1][1] if x else None for x in digs]), hd < 4)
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
    n = len(seen_from)
    got = through("2606:4700:4700::5", b"z" * 128, wait=4)
    check("11. IPv6: no AAAA given out yet: the connection to 2606:4700:4700::5 gets nothing through (%r)" % (got,), not got and len(seen_from) == n)
    r = ask("v6.example.test", 28)
    check("    the sinkhole answered the AAAA 2606:4700:4700::5", r[3] & 15 == 0 and socket.inet_pton(socket.AF_INET6, "2606:4700:4700::5") in r)
    time.sleep(0.3)
    v6data = data[:30000]
    t0 = time.time(); got = through("2606:4700:4700::5", v6data)
    check("    after the answer: %d bytes through the exit over IPv6 and back exact (%.2f s)" % (len(v6data), time.time() - t0), got is not None and hashlib.sha256(got).digest() == hashlib.sha256(v6data).digest())
    check("    the target saw the exit node, not the client (%s)" % seen_from[n:], len(seen_from) > n and CLIENT6 not in seen_from[n:])
    n = len(seen_from)
    got = through("2606:4700:4700::6", b"w" * 128, wait=4)
    check("    2606:4700:4700::6, never answered for: refused (%r)" % (got,), not got and len(seen_from) == n)
    if os.environ.get("ZH_SEAL_TEST"):
        check("10. sealed links: %d packets (%d bytes) on the seal port, %d on the HTTP port, %d with readable HTTP" % (seen["seal"], seen["bytes"], seen["http"], seen["readable"]), seen["seal"] > 50 and seen["http"] == 0 and seen["readable"] == 0)
    if os.environ.get("ZH_CONVERGE_TEST"):
        check("8. the exit learned that home cannot be dialled from its poll, not from a list", "cannot be dialled" in open(nodes[0][1] + "/e").read())
        check("9. cover traffic: the exit hears digest frames of exactly 900 bytes; home sends them at a steady pace (%s)" % re.findall(r"cover traffic running \((\d+) frames", open(nodes[1][1] + "/e").read())[-1:], "(900 bytes)" in open(nodes[0][1] + "/e").read() and "cover traffic running" in open(nodes[1][1] + "/e").read())
    for p, d in nodes: print("   (%s: %d genome restart(s))" % (d.split("-")[-1], open(d + "/e").read().count("shared genome with a peer starts again")))
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-1800:])
        if not os.environ.get("ZH_KEEP_LOGS"): shutil.rmtree(d, ignore_errors=True)
        else: print("   logs kept in", d)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
