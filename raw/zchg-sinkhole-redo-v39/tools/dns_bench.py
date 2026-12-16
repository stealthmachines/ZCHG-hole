#!/usr/bin/env python3
"""tools/dns_bench.py DAEMON - DNS throughput and latency of the daemon on loopback. Standard library only.

It starts the daemon on loopback with a blocklist of N domains, a local record and a small fake upstream, then measures:
  blocked   a name on the blocklist (answered from the gravity table)
  local     a name in local.hosts
  cached    a forwarded name already in the cache
  cold      a forwarded name not yet seen (limited by the fake upstream, which is Python: read it as a floor, not a ceiling)
For each: answers per second with W queries in flight from P sender processes, and single-query latency p50 / p99 / max.
Every answer is checked (id, rcode, an A record present or the block address), so a fast wrong answer does not count.
Usage: python3 tools/dns_bench.py bin/zchg_daemon [--domains 200000] [--seconds 3] [--procs 4] [--window 64]
"""
import argparse, multiprocessing as mp, os, random, select, shutil, socket, struct, subprocess, sys, tempfile, threading, time

DNS, HTTP, UP = 27853, 27854, 27855


def qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def query(name, qid):
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)


def good(resp, qid, want):
    if len(resp) < 12 or struct.unpack("!H", resp[:2])[0] != qid: return False
    if resp[3] & 0x0F != 0: return False                 # rcode
    an = struct.unpack("!H", resp[6:8])[0]
    if an < 1: return False
    return want is None or resp.endswith(want)           # A rdata is the last 4 bytes when there is one answer


def worker(kind, names, want, seconds, window, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False)
    s.connect(("127.0.0.1", DNS)); rnd = random.Random(os.getpid()); sent = got = bad = 0; pend = {}
    end = time.time() + seconds; qid = 1
    while time.time() < end or pend:
        while len(pend) < window and time.time() < end:
            qid = qid % 65535 + 1
            if qid in pend: continue
            n = names(rnd); pend[qid] = n
            try: s.send(query(n, qid)); sent += 1
            except BlockingIOError: del pend[qid]; break
        r, _, _ = select.select([s], [], [], 0.05)
        if not r:
            if time.time() > end + 1.0: break
            continue
        while True:
            try: d = s.recv(2048)
            except BlockingIOError: break
            q = struct.unpack("!H", d[:2])[0]
            if q in pend:
                del pend[q]; got += 1
                if not good(d, q, want): bad += 1
    out.put((sent, got, bad))


def latency(names, want, n=2000):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect(("127.0.0.1", DNS)); rnd = random.Random(7); t = []
    for i in range(n):
        q = query(names(rnd), i + 1); a = time.perf_counter(); s.send(q)
        try: d = s.recv(2048)
        except socket.timeout: continue
        t.append(time.perf_counter() - a)
    t.sort(); return (t[len(t) // 2] * 1e6, t[int(len(t) * .99)] * 1e6, t[-1] * 1e6) if t else (0, 0, 0)


def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", UP))
    while True:
        d, a = s.recvfrom(1024)
        r = d[:2] + b"\x81\x80" + d[4:6] + b"\x00\x01\x00\x00\x00\x00" + d[12:]          # response, 1 question, 1 answer
        r += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x5d\xb8\xd8\x22"          # 93.184.216.34, ttl 300
        s.sendto(r, a)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("daemon"); ap.add_argument("--domains", type=int, default=200000)
    ap.add_argument("--seconds", type=float, default=3); ap.add_argument("--procs", type=int, default=4); ap.add_argument("--window", type=int, default=64)
    a = ap.parse_args(); d = tempfile.mkdtemp(prefix="zh-dnsbench-"); os.makedirs(d + "/lists")
    with open(d + "/lists/bench.list", "w") as f:
        f.write("# generated\n"); [f.write(f"0.0.0.0 blk{i}.bench.test\n") for i in range(a.domains)]
    open(d + "/local.hosts", "w").write("192.168.1.10 nas.lan\n")
    threading.Thread(target=upstream, daemon=True).start()
    env = dict(os.environ, LN_LOCAL_NODE="127.0.0.1", LN_CLUSTER_SECRET="bench", LN_HTTP_PORT=str(HTTP), LN_BIND="127.0.0.1", ZH_DATA_DIR=d,
               ZH_DNS_PORT=str(DNS), ZH_DNS_BIND="127.0.0.1", ZH_DNS_BIND6="off", ZH_UPSTREAMS=f"127.0.0.1:{UP}", ZH_ADMIN_TOKEN="bench-token-0123456789",
               ZH_GRAVITY_INTERVAL_H="0", ZH_RATE_LIMIT="0", ZH_ADMIN_TLS_PORT="0")
    log = open(d + "/log", "w"); p = subprocess.Popen([a.daemon], env=env, stdout=log, stderr=log)
    try:
        time.sleep(1.5 + a.domains / 200000.0)
        if p.poll() is not None: print("daemon did not start:", open(d + "/log").read()[-600:]); return 2
        rss = int([l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1]) // 1024 if os.path.exists(f"/proc/{p.pid}/status") else 0
        print(f"daemon pid {p.pid}, {a.domains} blocklist domains loaded, {rss} MiB resident; {a.procs} senders x {a.window} in flight, {a.seconds:.0f} s each\n")
        cold = iter(range(10**9))
        kinds = [("blocked", lambda r: f"blk{r.randrange(a.domains)}.bench.test", b"\x00\x00\x00\x00"),
                 ("local", lambda r: "nas.lan", bytes([192, 168, 1, 10])),
                 ("cached", lambda r: f"cached{r.randrange(50)}.example.test", bytes([93, 184, 216, 34])),
                 ("cold", lambda r: f"cold{r.randrange(10**9)}.example.test", bytes([93, 184, 216, 34]))]
        for n in range(50):                                                   # warm the cache
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(query(f"cached{n}.example.test", 99), ("127.0.0.1", DNS))
            try: s.recv(512)
            except socket.timeout: pass
        print(f"{'kind':8s} {'answers/s':>10s} {'wrong':>6s} {'lost':>6s}   p50 us   p99 us   max us")
        for name, names, want in kinds:
            q = mp.Queue(); ps = [mp.Process(target=worker, args=(name, names, want, a.seconds, a.window, q)) for _ in range(a.procs)]
            [x.start() for x in ps]; res = [q.get() for _ in ps]; [x.join() for x in ps]
            sent, got, bad = (sum(r[i] for r in res) for i in range(3)); lat = latency(names, want)
            print(f"{name:8s} {got / a.seconds:10.0f} {bad:6d} {sent - got:6d}  {lat[0]:7.0f}  {lat[1]:7.0f}  {lat[2]:7.0f}")
        return 0
    finally:
        p.terminate(); p.wait(timeout=5); shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
