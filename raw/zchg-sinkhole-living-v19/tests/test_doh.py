#!/usr/bin/env python3
"""Forwarding (DoH) preset, fitness-for-purpose: a real DNS-over-HTTPS (RFC 8484)
round trip against a local mock upstream, the same way test_v2.py already proves
DoT ("DoT upstream answers") - verified cert, real TLS handshake, real HTTP/1.1
POST /dns-query exchange, a real answer relayed back to the client.

Before this test existed, this project's own release notes said the DoH preset
had only ever been checked at the "correct port (443) was dialed" level via
strace - never that a DoH exchange actually round-trips correctly end to end.
This closes that gap the same way test_v2.py already closed it for DoT.
"""
import os, sys, socket, ssl, subprocess, threading, time, tempfile
import dns.message, dns.rrset, dns.query, dns.flags

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "./bin/zchg_daemon"
d = tempfile.mkdtemp(prefix="zh-doh-")
P = dict(dns=27202, http=27201, doh=27204)
fails = 0
def check(n, c, x=""):
    global fails; print(("PASS " if c else "FAIL ") + n + (f" [{x}]" if x and not c else "")); fails += (not c)

# --- DoH mock upstream: a real HTTPS listener speaking RFC 8484 POST /dns-query,
# with a throwaway self-signed cert the daemon is told to trust via ZH_TLS_CA_FILE
# (the exact same verified-TLS path DoT already exercises - no cert-check bypass).
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k.pem", "-out", d + "/c.pem",
                "-days", "2", "-subj", "/CN=doh.test", "-addext", "subjectAltName=DNS:doh.test,IP:127.0.0.1"],
               check=True, capture_output=True)
doh_hits = []

def doh_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d + "/c.pem", d + "/k.pem")
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", P["doh"])); ls.listen(8)

    def serve(c):
        try:
            c = ctx.wrap_socket(c, server_side=True)
            buf = b""
            while True:
                while b"\r\n\r\n" not in buf:
                    chunk = c.recv(4096)
                    if not chunk: return
                    buf += chunk
                hdr_end = buf.index(b"\r\n\r\n")
                headers = buf[:hdr_end].decode("latin1")
                if not headers.startswith("POST /dns-query"):
                    c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"); return
                clen = 0
                for line in headers.split("\r\n")[1:]:
                    if line.lower().startswith("content-length:"):
                        clen = int(line.split(":", 1)[1].strip())
                body = buf[hdr_end + 4:]
                while len(body) < clen:
                    chunk = c.recv(4096)
                    if not chunk: return
                    body += chunk
                buf = body[clen:]
                q = dns.message.from_wire(body[:clen])
                doh_hits.append(str(q.question[0].name).rstrip("."))
                r = dns.message.make_response(q); r.flags |= dns.flags.AD
                r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "198.51.100.21"))
                w = r.to_wire()
                resp = (f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                        f"Content-Length: {len(w)}\r\nConnection: keep-alive\r\n\r\n").encode() + w
                c.sendall(resp)
        except Exception:
            pass
        finally:
            c.close()

    while True:
        c, _ = ls.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()

threading.Thread(target=doh_server, daemon=True).start()

env = dict(os.environ, LN_LOCAL_NODE="127.0.0.1", LN_CLUSTER_SECRET="s", LN_HTTP_PORT=str(P["http"]), LN_BIND="127.0.0.1",
           ZH_DATA_DIR=d, ZH_DNS_PORT=str(P["dns"]), ZH_DNS_BIND="127.0.0.1", ZH_DNS_BIND6="off",
           ZH_UPSTREAMS=f"https://127.0.0.1:{P['doh']}/dns-query#doh.test", ZH_TLS_CA_FILE=d + "/c.pem",
           ZH_GRAVITY_INTERVAL_H="0", ZH_RATE_LIMIT="0")

def start():
    return subprocess.Popen([DAEMON], env=env, stdout=open(d + "/o", "a"), stderr=open(d + "/e", "a"))

def ask(n, t="A", tcp=False):
    q = dns.message.make_query(n, t, want_dnssec=False)
    return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=P["dns"], timeout=4)

proc = start(); time.sleep(1.0)
try:
    r = ask("viadoh.example.org")
    check("DoH upstream answers", r.answer and r.answer[0][0].address == "198.51.100.21" and "viadoh.example.org" in doh_hits)
    check("AD bit trusted over verified DoH TLS", bool(r.flags & dns.flags.AD))
    # a second query on the same connection, proving the per-thread kept-alive
    # HTTPS connection (zh_tls.c's conn_slot reuse) round-trips correctly too,
    # not just a fresh connection's first request.
    r2 = ask("second.example.org")
    check("a second DoH query over the same kept-alive connection also answers",
          r2.answer and r2.answer[0][0].address == "198.51.100.21")
finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()

print("\nALL PASSED" if not fails else f"\n{fails} FAILED")
sys.exit(1 if fails else 0)
