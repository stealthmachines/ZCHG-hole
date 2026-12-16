#!/usr/bin/env python3
"""DHCPv4 full lease-state replication between two cluster nodes: an ACK on
one node must show up on the other over the same anti-entropy sync channel
custom lists use, and a RELEASE must propagate as a tombstone (not just
disappear locally) - this is what makes cluster DHCP failover real rather
than just a pool-range split. Reuses the 127.0.0.2 / 127.0.0.3 loopback
aliases test_sync.py already relies on being present."""
import os, sys, socket, subprocess, time, json, tempfile, shutil, urllib.request, urllib.parse

def until(cond, limit=20.0):
    """poll instead of a fixed sleep: replication takes one sync interval, which is early on a quiet machine and late on a loaded one"""
    end = time.time() + limit
    while time.time() < end:
        if cond(): return True
        time.sleep(0.25)
    return cond()

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "dhcp-repl-token-0123456789"
nodes = []

def start(ip, http, dns, peer, peer_http, dhcp_s, dhcp_c):
    d = tempfile.mkdtemp(prefix="zh-dhcprepl-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="shared-secret-dhcp", LN_HTTP_PORT=str(http), LN_BIND=ip,
               ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip, ZH_UPSTREAMS="127.0.0.1:1", ZH_ADMIN_TOKEN=TOK,
               ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="5",
               ZH_DHCP="1", ZH_DHCP_RANGE="10.77.0.100,10.77.0.120", ZH_DHCP_ROUTER="10.77.0.1",
               ZH_DHCP_PORT=str(dhcp_s), ZH_DHCP_CLIENT_PORT=str(dhcp_c))
    p = subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "w"), stderr=open(d + "/e", "w"))
    nodes.append((p, d)); return ip, http

def api(node, path, post=None):
    ip, port = node
    req = urllib.request.Request(f"http://{ip}:{port}{path}", method="POST" if post is not None else "GET",
        data=urllib.parse.urlencode(post).encode() if post is not None else None, headers={"X-ZH-Token": TOK})
    return json.loads(urllib.request.urlopen(req, timeout=3).read())

fails = 0
def check(n, c, extra=""):
    global fails; print(("PASS " if c else "FAIL ") + n + (f" ({extra})" if extra and not c else "")); fails += (not c)

def opt(buf, code):
    i = 240
    while i < len(buf) and buf[i] != 255:
        c, l = buf[i], buf[i + 1]
        if c == code: return buf[i + 2:i + 2 + l]
        i += 2 + l
    return None

def pkt(msgtype, extra=b"", ciaddr=None):
    mac = bytes.fromhex("020000000042")
    b = bytearray(300)
    b[0:4] = bytes([1, 1, 6, 0]); b[4:8] = b"\x12\x34\x56\x78"
    if ciaddr: b[12:16] = socket.inet_aton(ciaddr)
    b[28:34] = mac
    b[236:240] = bytes([99, 130, 83, 99])
    opts = bytes([53, 1, msgtype]) + extra + bytes([255])
    return bytes(b[:240]) + opts

try:
    A = start("127.0.0.2", 27301, 27302, "127.0.0.3", 27311, 27367, 27368)
    B = start("127.0.0.3", 27311, 27312, "127.0.0.2", 27301, 27369, 27370)
    time.sleep(1.0)

    check("cluster split reported on A (2 members)", api(A, "/api/dhcp").get("cluster_members") == 2)

    cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cs.bind(("127.0.0.2", 27368)); cs.settimeout(3)   # the server always replies to the configured client port
    cs.sendto(pkt(1), ("127.0.0.2", 27367))
    off, _ = cs.recvfrom(1500)
    ip = socket.inet_ntoa(off[16:20])
    check("DISCOVER offers an address in A's slice", ip.startswith("10.77.0."), ip)
    cs.sendto(pkt(3, bytes([50, 4]) + socket.inet_aton(ip)), ("127.0.0.2", 27367))
    ack, _ = cs.recvfrom(1500)
    check("REQUEST acked", opt(ack, 53) == b"\x05")

    check("lease visible on A immediately", any(l["ip"] == ip for l in api(A, "/api/dhcp")["leases"]))
    check("lease replicated to B (full lease-state replication)", until(lambda: any(l["ip"] == ip for l in api(B, "/api/dhcp")["leases"])))

    cs.sendto(pkt(7, ciaddr=ip), ("127.0.0.2", 27367))   # RELEASE (msgtype 7); ciaddr identifies the lease to drop
    time.sleep(0.3)
    check("lease gone from A right after RELEASE", not any(l["ip"] == ip for l in api(A, "/api/dhcp")["leases"]))
    check("release (tombstone) propagated to B", until(lambda: not any(l["ip"] == ip for l in api(B, "/api/dhcp")["leases"])))

    check("static reservation replicates too",
          api(A, "/api/dhcp/static", {"mac": "02:00:00:00:00:77", "ip": "10.77.0.110", "host": "repl-test"}).get("ok"))
    check("replicated static reservation visible on B",
          until(lambda: any(l["mac"] == "02:00:00:00:00:77" and l["static"] for l in api(B, "/api/dhcp")["leases"])))
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-1500:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
