#!/usr/bin/env python3
"""The TCP-over-cluster tunnel, coded with the genome: home node A listens, public node B dials an echo server. Structured and random bytes go through and
come back exact. Loopback aliases 127.0.0.37 / 127.0.0.38 / 127.0.0.41."""
import os, sys, subprocess, time, tempfile, shutil, socket, threading, hashlib, random
DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
fails = 0; nodes = []
def check(n, c):
    global fails; print(("PASS " if c else "FAIL ") + n); fails += (not c)
def echo(ls):
    while True:
        try: c, _ = ls.accept()
        except OSError: return
        def h(c):
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
            c.close()
        threading.Thread(target=h, args=(c,), daemon=True).start()
ls = socket.socket(); ls.bind(("127.0.0.41", 0)); ls.listen(8); eport = ls.getsockname()[1]; threading.Thread(target=echo, args=(ls,), daemon=True).start()
def start(ip, http, dns, peer, peer_http, extra):
    d = tempfile.mkdtemp(prefix="zh-tun-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="tun-secret", LN_HTTP_PORT=str(http), LN_BIND=ip, ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip,
               ZH_UPSTREAMS="127.0.0.1:1", ZH_ADMIN_TOKEN="tun-token-0123456789", ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="3600", ZH_TUNNEL="1", ZH_TUNNEL_DEBUG="1", **extra)
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w")); nodes.append((p, d))
try:
    start("127.0.0.38", 27301, 27312, "127.0.0.37", 27301, {})
    start("127.0.0.37", 27301, 27302, "127.0.0.38", 27301, {"ZH_TUNNEL_LISTEN": "127.0.0.37:27399", "ZH_TUNNEL_PEER": "127.0.0.38", "ZH_TUNNEL_DEST": "127.0.0.41:%d" % eport})
    time.sleep(1.5)
    rnd = random.Random(5)
    payloads = {"json log": b"".join(b'{"client": "10.0.0.%d", "qname": "host%d.example.com", "status": "OK"}\n' % (rnd.randrange(250), rnd.randrange(900)) for _ in range(2500)),
                "random": bytes(rnd.randrange(256) for _ in range(60000)), "repeat": (b"0123456789abcdef" * 4096)}
    for name, data in payloads.items():
        s = socket.create_connection(("127.0.0.37", 27399), timeout=10); s.settimeout(20); out = bytearray()
        def rd():
            try:
                while len(out) < len(data):
                    c = s.recv(65536)
                    if not c: break
                    out.extend(c)
            except Exception: pass
        t = threading.Thread(target=rd); t.start(); t0 = time.time(); s.sendall(data); t.join(25)
        check("%s: %d bytes through the tunnel and back exact (%.2f s)" % (name, len(data), time.time() - t0), hashlib.sha256(bytes(out)).digest() == hashlib.sha256(data).digest())
        s.close()
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-1500:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
