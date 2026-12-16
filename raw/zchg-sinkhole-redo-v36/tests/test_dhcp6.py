#!/usr/bin/env python3
"""DHCPv6 (zh_dhcp6.c): SOLICIT/ADVERTISE/REQUEST/REPLY over loopback, plus
cluster lease-state replication to a second node (reuses the 127.0.0.2 /
127.0.0.3 loopback aliases test_sync.py already relies on being present).
Both nodes bind DHCPv6 to the 'lo' interface (needed to join ff02::1:2),
each on its own UDP port so they don't collide on the shared interface."""
import os, sys, socket, struct, subprocess, time, json, tempfile, shutil, urllib.request, urllib.parse

def until(cond, limit=20.0):
    """poll instead of a fixed sleep: replication takes one sync interval"""
    end = time.time() + limit
    while time.time() < end:
        if cond(): return True
        time.sleep(0.25)
    return cond()

try:
    socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
except OSError:
    print("SKIP: this host/container has no IPv6 socket support at all (AF_INET6 refused) - "
          "DHCPv6 fundamentally needs a real IPv6 stack (UDP6 bind + ff02::1:2 multicast join), "
          "so there is nothing this test can exercise here. Not a zh_dhcp6.c failure: see README-HOLE.md.")
    sys.exit(0)

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
TOK = "dhcp6-token-0123456789"
nodes = []

def start(ip, http, dns, peer, peer_http, d6_s, d6_c):
    d = tempfile.mkdtemp(prefix="zh-dhcp6-")
    env = dict(os.environ, LN_LOCAL_NODE=ip, LN_CLUSTER_SECRET="shared-secret-v6", LN_HTTP_PORT=str(http), LN_BIND=ip,
               ZH_DATA_DIR=d, ZH_DNS_PORT=str(dns), ZH_DNS_BIND=ip, ZH_UPSTREAMS="127.0.0.1:1", ZH_ADMIN_TOKEN=TOK,
               ZH_GRAVITY_INTERVAL_H="0", ZH_DNS_BIND6="off", ZH_ADMIN_TLS_PORT="0", ZH_ADMIN_PLAIN="1",
               ZH_PEERS=peer, ZH_PEER_PORT=str(peer_http), ZH_SYNC_INTERVAL="5",
               ZH_DHCP6="1", ZH_DHCP6_IFACE="lo", ZH_DHCP6_RANGE="fd00:9::100,fd00:9::110",
               ZH_DHCP6_DNS="fd00:9::1", ZH_DHCP6_PORT=str(d6_s), ZH_DHCP6_CLIENT_PORT=str(d6_c))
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

def opt(buf, off):
    code, olen = struct.unpack("!HH", buf[off:off + 4])
    return code, olen, buf[off + 4:off + 4 + olen], off + 4 + olen

def find_opt(buf, start, end, want):
    off = start
    while off < end:
        code, olen, data, nxt = opt(buf, off)
        if code == want: return data
        off = nxt
    return None

def find_iaaddr(ia_data):
    return find_opt(ia_data, 12, len(ia_data), 5)   # OPT_IAADDR, skipping IAID/T1/T2

def build(msgtype, xid, duid, iaid, addr=None):
    b = bytes([msgtype]) + xid
    b += struct.pack("!HH", 1, len(duid)) + duid                              # CLIENTID
    ia = struct.pack("!III", iaid, 0, 0)
    if addr:
        ia += struct.pack("!HH", 5, 24) + socket.inet_pton(socket.AF_INET6, addr) + struct.pack("!II", 1800, 3600)
    b += struct.pack("!HH", 3, len(ia)) + ia                                  # IA_NA
    return b

try:
    A = start("127.0.0.2", 27201, 27202, "127.0.0.3", 27211, 27547, 27546)
    B = start("127.0.0.3", 27211, 27212, "127.0.0.2", 27201, 27647, 27646)
    time.sleep(1.0)

    cs = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    cs.bind(("::1", 27546)); cs.settimeout(3)                                # the server answers to its configured client port (ZH_DHCP6_CLIENT_PORT), not to the sender's port
    duid = bytes([0x00, 0x03, 0x00, 0x01]) + bytes.fromhex("aabbccddeeff")
    xid = os.urandom(3)

    cs.sendto(build(1, xid, duid, 1), ("::1", 27547))                         # SOLICIT -> node A
    adv, _ = cs.recvfrom(1500)
    check("DHCPv6 ADVERTISE received", adv[0] == 2, f"type={adv[0]}")
    ia = find_opt(adv, 4, len(adv), 3)
    check("ADVERTISE carries IA_NA", ia is not None)
    iaaddr = find_iaaddr(ia) if ia else None
    check("ADVERTISE offers an address", iaaddr is not None)
    offered = socket.inet_ntop(socket.AF_INET6, iaaddr[:16]) if iaaddr else None
    check("offered address is in the configured /64", bool(offered) and offered.startswith("fd00:9::"), str(offered))

    cs.sendto(build(3, xid, duid, 1, offered), ("::1", 27547))                 # REQUEST -> node A
    rep, _ = cs.recvfrom(1500)
    check("DHCPv6 REPLY received", rep[0] == 7, f"type={rep[0]}")
    ia2 = find_opt(rep, 4, len(rep), 3)
    iaaddr2 = find_iaaddr(ia2) if ia2 else None
    leased = socket.inet_ntop(socket.AF_INET6, iaaddr2[:16]) if iaaddr2 else None
    check("REPLY ACKs the same address", leased == offered, f"{leased} != {offered}")

    leases = api(A, "/api/dhcp6")["leases"]
    check("lease visible via /api/dhcp6 on node A", any(l["ip"] == offered for l in leases))

    check("DHCPv6 lease replicated to node B", until(lambda: any(l["ip"] == offered for l in api(B, "/api/dhcp6")["leases"])))

    duid_hex = duid.hex()
    check("static reservation API (v6)",
          api(A, "/api/dhcp6/static", {"duid": "aa" * 8, "iaid": "7", "ip": "fd00:9::105", "host": "printer6"}).get("ok"))
    check("v6 static reservation replicated to node B",
          until(lambda: any(l["duid"] == "aa" * 8 and l["iaid"] == 7 for l in api(B, "/api/dhcp6")["leases"])))

    info = api(A, "/api/dhcp6")
    check("cluster split reported (2 members)", info.get("cluster_members") == 2, str(info.get("cluster_members")))
finally:
    for p, d in nodes:
        p.terminate(); p.wait(timeout=5)
        if fails: print(open(d + "/e").read()[-1500:])
        shutil.rmtree(d, ignore_errors=True)
print("ALL PASSED" if not fails else f"{fails} FAILED"); sys.exit(1 if fails else 0)
