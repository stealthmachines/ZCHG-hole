#!/usr/bin/env python3
"""tools/pipe_bench.py - live benchmark: the hdgl:// tunnel beside a plain TCP
pipe, over the same link, with the same bytes.

Far end (e.g. the VPS), one sink per pipe:
    python3 pipe_bench.py sink 10.77.0.1:9901      # traditional pipe target
    python3 pipe_bench.py sink 127.0.0.1:9902      # ZH_TUNNEL_DEST for the hdgl pipe

Near end (e.g. a home node), with ZH_TUNNEL_LISTEN=127.0.0.1:9900,
ZH_TUNNEL_PEER=<far node>, ZH_TUNNEL_DEST=127.0.0.1:9902 in its env:
    python3 pipe_bench.py send --iface wg0 --size 262144 \
        traditional=10.77.0.1:9901 hdgl=127.0.0.1:9900

For each pipe and each payload kind it sends SIZE bytes, waits for the sink
to confirm it got every byte (length and SHA-256), and reports wall time, goodput, and how many
bytes actually crossed --iface (from /proc/net/dev), so the wire cost of each
pipe is measured, not estimated.
"""
import argparse, hashlib, json, os, random, socket, struct, sys, time


_kinds_cache = {}


def kinds(size):
    if size in _kinds_cache:
        return _kinds_cache[size]
    _kinds_cache.clear()
    _kinds_cache[size] = out = _make_kinds(size)
    return out


def _make_kinds(size):
    rnd = random.Random(7)
    out = {"random": os.urandom(size)}
    words = ["ads", "track", "pixel", "metrics", "cdn", "stat", "beacon", "sync"]
    lines, total = [], 0
    while total < size:
        lines.append("0.0.0.0 %s%d.%s.com\n" % (rnd.choice(words), rnd.randrange(1000), rnd.choice(words)))
        total += len(lines[-1])
    out["blocklist"] = "".join(lines).encode()[:size]
    rec, total = [], 0
    while total < size:
        rec.append(json.dumps({"client": "192.168.0.%d" % rnd.randrange(1, 255), "qname": "host%d.example.com" % rnd.randrange(5000),
                               "qtype": "A", "status": rnd.choice(["OK", "OK", "OK", "BLOCKED"]), "ms": rnd.randrange(80)}) + "\n")
        total += len(rec[-1])
    out["json-log"] = "".join(rec).encode()[:size]
    obj = os.urandom(min(size, 65536))
    out["repeat"] = (obj * (size // len(obj) + 1))[:size]     # the same 64 KiB object again and again
    out["zeros"] = bytes(size)
    return out


def iface_bytes(iface):
    if not iface:
        return 0, 0
    with open("/proc/net/dev") as f:
        for line in f:
            if line.strip().startswith(iface + ":"):
                v = line.split(":", 1)[1].split()
                return int(v[0]), int(v[8])          # rx, tx
    raise SystemExit("no interface %s" % iface)


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return bytes(buf)


def sink(addr):
    host, port = addr.rsplit(":", 1)
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((host, int(port))); ls.listen(4)
    print("sink listening on", addr, flush=True)
    while True:
        c, _ = ls.accept()
        try:
            n = struct.unpack("!Q", recv_exact(c, 8))[0]
            if n >> 63:                                  # download: send n bytes of a payload kind, then its SHA-256
                n &= (1 << 63) - 1
                kind = recv_exact(c, 16).rstrip(b"\0").decode()
                if kind == "warm":                       # build the payloads before anything is timed
                    kinds(n); c.sendall(b"OK"); continue
                data = kinds(n)[kind]
                c.sendall(data + hashlib.sha256(data).digest())
                recv_exact(c, 2)
                continue
            data = recv_exact(c, n)
            c.sendall(b"OK" + struct.pack("!Q", n) + hashlib.sha256(data).digest())
        except Exception as e:
            print("sink:", e, flush=True)
        finally:
            c.close()


def send_one(addr, data, timeout):
    host, port = addr.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.sendall(struct.pack("!Q", len(data)) + data)
    ack = recv_exact(s, 42)
    s.close()
    if ack[:2] != b"OK" or struct.unpack("!Q", ack[2:10])[0] != len(data):
        raise RuntimeError("bad ack")
    if ack[10:] != hashlib.sha256(data).digest():
        raise RuntimeError("bytes arrived changed (sha-256 differs)")


def fetch_one(addr, kind, n, timeout):
    host, port = addr.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.sendall(struct.pack("!Q", n | (1 << 63)) + kind.encode().ljust(16, b"\0"))
    data = recv_exact(s, n)
    digest = recv_exact(s, 32)
    s.sendall(b"OK")
    s.close()
    if hashlib.sha256(data).digest() != digest:
        raise RuntimeError("bytes arrived changed (sha-256 differs)")


def send(args):
    payloads = kinds(args.size)
    pipes = [p.split("=", 1) for p in args.pipes]
    print("%-12s %-10s %10s %10s %12s %10s" % ("pipe", "payload", "seconds", "KiB/s", "wire bytes", "wire/data"))
    results = []
    if args.download:
        for name, addr in pipes:
            host, port = addr.rsplit(":", 1)
            w = socket.create_connection((host, int(port)), timeout=args.timeout)
            w.sendall(struct.pack("!Q", args.size | (1 << 63)) + b"warm".ljust(16, b"\0")); recv_exact(w, 2); w.close()
    for kind, data in payloads.items():
        for name, addr in pipes:
            rx0, tx0 = iface_bytes(args.iface)
            t0 = time.time()
            try:
                if args.download: fetch_one(addr, kind, len(data), args.timeout)
                else: send_one(addr, data, args.timeout)
                ok = True
            except Exception as e:
                ok = False; err = str(e)
            dt = time.time() - t0
            time.sleep(1.0)                              # let trailing ACKs/frames settle
            rx1, tx1 = iface_bytes(args.iface)
            wire = (rx1 - rx0) + (tx1 - tx0)
            if ok:
                print("%-12s %-10s %10.2f %10.1f %12d %9.2fx" % (name, kind, dt, len(data) / 1024 / dt, wire, wire / len(data)), flush=True)
            else:
                print("%-12s %-10s   FAILED after %.1fs: %s" % (name, kind, dt, err), flush=True)
            results.append({"pipe": name, "payload": kind, "bytes": len(data), "ok": ok, "seconds": dt, "wire_bytes": wire})
    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("sink"); s.add_argument("addr")
    t = sub.add_parser("send")
    t.add_argument("pipes", nargs="+", help="name=host:port")
    t.add_argument("--size", type=int, default=262144)
    t.add_argument("--iface", default="", help="interface whose rx+tx bytes count as wire cost (e.g. wg0)")
    t.add_argument("--timeout", type=float, default=300)
    t.add_argument("--json", default="")
    t.add_argument("--download", action="store_true", help="measure the far end sending to us instead")
    a = ap.parse_args()
    sink(a.addr) if a.mode == "sink" else send(a)


if __name__ == "__main__":
    main()
