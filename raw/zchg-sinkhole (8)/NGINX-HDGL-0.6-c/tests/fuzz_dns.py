#!/usr/bin/env python3
"""Throw malformed DNS packets at a running daemon (default 127.0.0.1:25354); it must survive."""
import socket, random, struct, sys
port = int(sys.argv[1]) if len(sys.argv) > 1 else 25354
random.seed(1337)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.01)
hdr = lambda qd=1, an=0, ns=0, ar=0, fl=0x0100: struct.pack(">HHHHHH", random.getrandbits(16), fl, qd, an, ns, ar)
corpus = []
corpus.append(b"")                                   # empty
corpus.append(b"\x00" * 11)                          # short header
corpus.append(hdr() + b"\xc0\x0c" + b"\x00\x01\x00\x01")                 # pointer to itself in question
corpus.append(hdr() + b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x3f" + b"c" * 63 + b"\x3f" + b"d" * 63 + b"\x00\x00\x01\x00\x01")  # >253
corpus.append(hdr() + b"\x05abcde" + b"\x00\x00\x01")                    # truncated question
corpus.append(hdr(qd=0))                             # no question
corpus.append(hdr(qd=65535, an=65535, ns=65535, ar=65535) + b"\x01a\x00\x00\x01\x00\x01")
corpus.append(hdr(fl=0x8100) + b"\x01a\x00\x00\x01\x00\x01")             # a response, not a query
corpus.append(hdr(fl=0x2800) + b"\x01a\x00\x00\x01\x00\x01")             # opcode UPDATE
corpus.append(hdr(ar=1) + b"\x01a\x03com\x00\x00\x01\x00\x01" + b"\x00\x00\x29\xff\xff\x00\x00\x80\x00\xff\xff" + b"x" * 10)  # bogus OPT rdlen
corpus.append(hdr(ar=40) + b"\x01a\x03com\x00\x00\x01\x00\x01" + b"\xc0\x0c" * node A)
corpus.append(hdr() + b"\x01\xff\x01\x80\x00\x00\x01\x00\x01")           # weird label bytes
n = 0
for i in range(30000):
    base = random.choice(corpus)
    if i % 3 == 0 and base:
        b = bytearray(base)
        for _ in range(random.randint(1, 6)): b[random.randrange(len(b))] = random.getrandbits(8)
        base = bytes(b[:random.randint(0, len(b))] if random.random() < 0.3 else b)
    elif i % 3 == 1:
        base = bytes(random.getrandbits(8) for _ in range(random.randint(0, 600)))
    s.sendto(base, ("127.0.0.1", port)); n += 1
    try: s.recvfrom(65535)
    except socket.timeout: pass
# daemon must still answer a sane query
import dns.message, dns.query
r = dns.query.udp(dns.message.make_query("alive-check.example.org", "A"), "127.0.0.1", port=port, timeout=3)
print(f"sent {n} malformed packets; daemon alive, rcode={r.rcode()}")
