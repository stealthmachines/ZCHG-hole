# ZCHG Hole 0.4.0: test and benchmark results

Run 2026-12-14. Everything here can be reproduced from this tree with the commands in each section. Figures come from one run on one machine
unless a table says otherwise; read them as "what it did", not as a guarantee. Where something was not measured, that is said.

## What was run, where

| Where | What it is |
|---|---|
| Loopback, on a developer machine (WSL 2, gcc 11, `-O2`) | every test, the DNS benchmark, the hybrid pipe under a simulated bad link |
| Three Debian nodes, two on a home LAN (**node A**, **node B**) and one public (**the VPS**), 63 ms round trip home to public | the live hybrid-pipe benchmark, daemon 0.4.0 installed and health-checked |
| node B (as root) | the one resolver test that needs port 53 |

No test or benchmark sent a query to a public resolver, a root server or anyone outside these three nodes. The resolver tests use fake servers on loopback.

## 1. Tests (all pass)

`sh tools/zh_test_all.sh` runs everything below; run it as root so the resolver test can bind port 53.

| Group | Result |
|---|---|
| Daemon: DNS, lists, groups, regex, API, DoT, HTTPS (`tests/test_hole.py`, `test_v2.py`) | 41 + 30 checks pass |
| Cluster sync: lists, tombstones, replication (`test_sync.py`) | 5 pass |
| DNS over HTTPS (`test_doh.py`), live cache apply (`test_cache_live_apply.py`) | 3 + 6 pass |
| DHCPv4 and DHCPv6, split pool, replicated leases (`test_dhcp_repl.py`, `test_dhcp6.py`) | 9 + 11 pass |
| Iterative resolver: referrals, glue, CNAME, deep chains, unreachable server (`test_iter.c`, root) | 6 pass |
| DNSSEC cryptography (`test_dnssec.c`) | all pass |
| HDGL living codec (`test_hdgl_living.c`) | 31 pass |
| Dashboard presets (`test_presets.js`) | all pass |
| Fuzz: 30,000 malformed or mutated packets at a running daemon (`fuzz_dns.py`) | see section 1.1 |
| Hybrid codec (`aether/`): ring, strands, z8 tunnel, genome, origin frames, axioms (34 checks), end-to-end | all pass |
| `make law`: the axioms as law in the code | pass |
| `make nothirdparty`: the hybrid builds from libc and libm only | pass |
| UBSan and ASan on the tunnel and origin frames | clean |
| The pipe under 3 to 5 % loss, up to 50 % reordering, up to 30 % duplication (`make pipe_test`) | 4 of 4 configurations deliver every payload exactly |
| Genome persistence (`dna_persist_test`): same result with and without the memo, save and load, damaged file refused | pass |

### 1.1 Fuzz

30,000 malformed and mutated packets (empty, truncated, self-pointing names, oversize labels, bogus EDNS, UPDATE opcodes, random bytes) were sent to a running daemon. It survived and still answered a normal query afterwards.

### 1.2 Five tests were wrong, not the daemon

While running everything fresh, five tests failed. None was a daemon bug; they are fixed in this tree:

- `test_dhcp6.py` listened on an ephemeral port while the server answers to its configured client port, so it could not pass as written. It now binds that port.
- `test_sync.py`, `test_dhcp_repl.py`, `test_dhcp6.py` waited a fixed 3.5 s for replication, which is one sync interval and failed on a loaded machine about one run in three. They now poll up to 20 s.
- `test_v2.py` compared the daemon version with a hard-coded old string. It now reads `ZH_VERSION` from the header.

## 2. DNS benchmark (`tools/dns_bench.py`)

`python3 tools/dns_bench.py bin/zchg_daemon --domains 200000`. Loopback, a 200,000-domain blocklist (21 MiB resident for the whole daemon), 4 sender processes with 64 queries in flight, 3 s each.
Every answer is checked (id, rcode, the expected address), so a fast wrong answer is not counted. The senders are Python, so these figures are a floor for the daemon.

| Query | Answers per second | Wrong | Lost | Single-query latency p50 / p99 / max |
|---|---|---|---|---|
| blocked (on the blocklist) | 45,122 | 0 | 0 | 88 / 206 / 471 µs |
| local record | 50,748 | 0 | 0 | 72 / 187 / 394 µs |
| cached (forwarded earlier) | 42,092 | 0 | 0 | 70 / 187 / 425 µs |
| cold (forwarded, answered by a Python fake upstream) | 20,493 | 0 | 34 | 191 / 402 / 1,244 µs |

The cold row is bounded by the Python upstream, not the daemon. Real recursive and forwarding latency depends on the network and was not measured here (see "Not measured").

## 3. The hybrid pipe, live

`aether/pipe_udp.c`: the order-free hybrid pipe (every frame carries its own number and ring step, so arrival order does not matter; a window of 32 frames; the sender resends only what is missing),
with a genome that is kept between sessions. Three pipes ran at the same time: node B to the VPS, node A to the VPS, node B to node A.
1 MiB of each kind per pipe, window 32, the receiving end restarted between sessions, same kind of traffic with different records in session 2.
**30 of 30 transfers arrived exactly (length and checksum), 0 retransmissions.**

Wire bytes divided by data bytes (lower is better; 1.0 is no saving):

| Traffic | Session 1 (empty genome) | Session 2 (genome kept) |
|---|---|---|
| random bytes | 1.027x | 1.027x (cannot be compressed, costs 2.7 % framing) |
| JSON log | 0.297x | 0.270x |
| blocklist text | 0.820x | 0.752x |
| the same 64 KiB repeated | 0.126x | 0.127x |
| zeros | 74 bytes for 1 MiB | 74 bytes for 1 MiB |

Goodput in KiB/s, three pipes at once (session 2): JSON log 177 to 282, blocklist 104 to 147, random 74 to 182, repeat 151 to 299.
The genome is a fixed-size table; after two sessions of all five kinds its file is 28 MB, and it cannot grow past 64 MiB.

Learning curve on one pair, three sessions, JSON log: 0.297x, 0.254x, 0.249x on the wire, 332 to 362 KiB/s.

## 3a. Is the hybrid pipe secure? (redo-v27)

As first built it was not (public ring seed, no authentication; a listener without the key still read 75 to 80 % of the symbols). It was patched with the tree's own keyed mix only (`aether/pipe_auth.h`; details in `tri-emergent/NOTES.md` section 14): a shared secret, a mutual hello, a fresh session key, a 12-byte tag on every datagram, and encrypted frame bodies.

| Test (`make auth_test conf_test attack_test`) | Result |
|---|---|
| every single-bit alteration of a 1400-byte frame (11,200) and of the tag (96) | all rejected |
| a key differing in any one of 128 bits | rejected |
| 1,000,000 random tag guesses | 0 accepted |
| tag bits flipped by one flipped input bit | 0.47 to 0.53 (ideal 0.5) |
| 200,000 tags: repeats of the first 64 bits | 0 |
| hello bit flipped: session-key bits changed | 63.7 of 128 on average |
| an attacker on the allowed address, no key: 200 random datagrams, an untagged reset, an untagged end, a hello under a wrong key | no reply to any |
| a recorded session's reset and frame replayed into the next session; any altered frame; a frame under a made-up key | none acknowledged |
| a wrong-key sender | no session |
| a listener without the key, symbols read correctly | 0.4 % (chance 0.2 %); the same frames unencrypted: 99.8 % |
| ciphertext byte distribution, chi-square over 256 values | 248 (255 expected) |

Live, three nodes, keyed from each node's own cluster secret: 18 of 18 transfers exact, 0 retransmissions but one, a wrong-key sender refused; wire cost +1 % (JSON log 0.300x, then 0.272x with the genome kept; blocklist 0.827x, then 0.756x; random 1.036x), speed unchanged.

**What this does not show:** that the keyed mix resists a determined forger or key-recovery attack. These are behaviour and statistical tests, not a proof, and the mix has had no outside analysis.
Also found: the first 32 output bytes of the mix do not diffuse (tags and keys use byte 32 on). Not hidden: frame length (how compressible the data is), the lock word, the genome fingerprint in the reset.
The daemon's own tunnel is unchanged: HMAC-authenticated, not encrypted.

## 3b. Ring speed (redo-v28)

Same output, faster: byte-identical frames, symbols and mix outputs (golden hashes, `tri-emergent/NOTES.md` section 15). One core, 400 KB JSON log: first pass 466 to 1589 KiB/s, known traffic 720 to 3228 KiB/s; keystream 3.9 to 7.1 MiB/s. Loopback keyed pipe, window 32, 1 MiB: JSON log 973 KiB/s, random 666, blocklist 423 (the live figures in section 3 were taken before this).

## 3c. The pipe inside the daemon (redo-v29)

Library (`pipe_lib_test`, one process, two ends over loopback): clean link 4,000 messages each way arrived whole and in order, wire 0.93x of the message bytes (the mix is a quarter random); 5 % loss, reorder and duplicates: 3,000 each way exact, 56 and 58 resends, 1.04x; the same with the session renewed 20 times: nothing lost; a 40 ms (+-10) long link with the same impairments: 1,500 each way exact. A wrong key never gets a session; 4,000 junk datagrams did not disturb a live session.

Daemon (`tests/test_pipe.py`, `tests/test_pipe_dns.py`, `tests/test_tunnel.py`, two daemons on loopback): list sync, a delete and 60 further entries crossed on the pipe; a node with another cluster secret got no session; with the pipe lost the entry arrived by HTTP. 300 DNS queries sent to node A, which has node B as its only (hdgl://) upstream and B resolving through a fake upstream: 300 of 300 answered correctly, 300 requests and 300 replies on the pipe. **For single queries the pipe is not smaller and not faster than the HTTP frames:** on the pipe a request cost 204 bytes out and a reply 220 (a 52-byte frame header, the HMAC and the pipe's tag and trailer around a query of about 35 bytes), and one query at a time took about 2.7 ms against 0.9 ms by HTTP, loopback. What the pipe gives the queries is authentication, encryption and loss tolerance on a UDP path, not a smaller query; whether it saves bytes on real traffic depends on how repetitive that traffic is, and this was not measured on real query traffic. The tunnel, now coded with the genome, carried 181 KB of JSON log, 60 KB random and 64 KB repeated bytes through two daemons and back byte-exact.

## 4. The daemon's tunnel (0.4.0, unchanged since the redo-v24 run)

1 MiB per kind through the daemon's own authenticated tunnel, one node at a time, hdgl codec against a plain TCP pipe over the same link:

| Traffic | hdgl wire / data | hdgl KiB/s |
|---|---|---|
| random | 1.22x | 1,090 |
| blocklist | 0.64x | 1,396 |
| JSON log | 0.70x | 1,508 |
| repeat | 1.22x | 1,074 |
| zeros | 0.01x | 2,373 |
| (plain pipe, any kind) | 1.05x | about 1,400 |

Honest reading: the daemon's tunnel is roughly 4 to 15 times faster than the hybrid pipe and compresses less. The hybrid pays for its 4096-bit ring and genome in CPU; it wins on the wire for text-like data
(0.25x to 0.75x against 0.64x to 0.70x), and loses on speed. It is not in the daemon yet.

## 5. Public release build

`sh tools/make_public.sh` builds `dist/zchg-hole-public.zip` from what is committed, replaces the maintainer's test-node names and paths in the notes with neutral wording,
removes old builds, then **scans the result and refuses to zip if anything private is left**: the maintainer's addresses and hostnames, e-mail addresses, any IPv4 address outside loopback,
documentation, LAN example and well-known resolver ranges, node ids, home-directory paths on nodes, secret-looking values, and files that belong on a node (`.env`, tokens, keys, genome files, logs, backups).
`tools/public_scan.sh DIR` is the scanner on its own. It was tested by planting six leaks (a server address, an e-mail, a LAN address, a secret, a node command, a node path); it caught all six.
The public tree builds, and passes the suites above.

## 6. Every preset through a test gateway, and the codecs (0.05, redo-v40 build, 2026-12-16)

**Setup.** Node B is the test gateway: its firewall redirects one client's TCP connections into the tunnel and it answers that client's DNS. The client is a separate container behind it. Each preset is applied through the dashboard's API with Experimental mode on, the node restarted where the preset asks, and then measured; the node is put back to its base settings before the next preset. The download is a 32 MiB file of random bytes, served by a small C server on the VPS (so it cannot compress and no third party rate-limits it); round trip home to VPS 63 ms. One run per preset, six uncached names for the cold lookups, the same six again for the cached ones.

| Preset | Cold lookup (average) | Cached lookup | 32 MiB download |
|---|---|---|---|
| Recursive | 407 ms | under 1 ms | 0.75 MB/s |
| Recursive + DNSSEC | 322 ms | under 1 ms | 0.72 |
| Forwarding (DoH) | 160 ms | under 1 ms | 0.75 |
| Forwarding (DoT) | 189 ms | under 1 ms | 0.72 |
| Tor (two-hop circuit) | 341 ms | under 1 ms | 0.73 |
| HA / Mesh | 355 ms | under 1 ms | 0.71 |
| Standalone | 129 ms | under 1 ms | 0.72 |
| Restore defaults | 89 ms | under 1 ms | 0.75 |
| Pipe hybrid | 363 ms | under 1 ms | 0.70 |
| Pipe plain | 412 ms | under 1 ms | 0.74 |
| Pipe Spiral8 | 376 ms | under 1 ms | 0.76 |
| Pipe wave | 343 ms | under 1 ms | 0.72 |
| Sealed | 345 ms | under 1 ms | 0.73 |
| Converge | 338 ms | under 1 ms | 0.69 |
| Transport off | every lookup failed (the exit refuses unsealed links from a sealed node) | | 0.80 |

Every preset that restarts was answering again after about 5 s. **What this shows:** the preset changes how fast a first lookup is, not how fast a download is: all of them sit near 0.72 MB/s (about 6 Mbit/s). During a download the VPS daemon used 100% of its one core and the gateway about 44%, which fits the cap being the tunnel's per-stream coding on an already-encrypted stream, but the cause was not isolated and no change was made for it. **Not measured:** more than one run per preset, several clients at once, or the exit under many streams. An earlier attempt that fetched a small public site over a hundred times is not reported: the site rate-limited it, so its failure counts said nothing about the presets.

**The codecs, on real files** (one machine, loopback):

| Tunnel codec (`tools/hdgl_bench`) | Wire size as a share of the data | Speed |
|---|---|---|
| Text, 2.8 MiB: delta only / step + ladder + wire | 103% / 58% | 25 / 44 MB/s |
| Program binary, 1.3 MiB | 98% / 75% | 14 / 22 MB/s |
| Compressed archive, 1.5 MiB | 104% / 105% | 5 / 12 MB/s |
| Repeating JSON log, 9.5 MiB | 96% / 52% | 33 / 66 MB/s |

| Pipe codec (`pipe_lib_test`, 4000 messages each way, 2.7 MB) | Clean link: wire size, speed | 5% loss |
|---|---|---|
| hybrid | 1.01x, 376 KiB/s | 1.04x, 234 KiB/s |
| plain | 1.31x, 432 KiB/s | 1.20x, 378 KiB/s |
| spiral8 | 1.75x, 184 KiB/s | 2.29x, 130 KiB/s |
| wave | 2.98x, 181 KiB/s | 2.93x, 151 KiB/s |

Every message arrived whole and in order in every case. The wave stealth carrier (`tools/static_bench`) carries about 0.75 to 1.75 bits per 256-byte frame (the wire is 1,170 to 2,731 times the data) with 0 to 4.7% wrong bits. **Not measured now:** the order-free, fast-ring, slot, wave-pipe and atom-stealth options (no harness runs today; the numbers on the wheel are from the version that introduced each), the admin-TLS and closed-resolver switches, and the genome kept between sessions.

## 7. IPv6 (0.06, redo-v42, 2026-12-16)

None of the lab nodes has global IPv6, so everything here ran on loopback, in private network namespaces, and on private `fd00::` addresses between the test containers. Real-internet IPv6 was not exercised.

| Test | Result |
|---|---|
| Root-hints resolver over IPv6 (`tests/test_iter.c`): start at `::1`, follow a referral with AAAA glue to the fake authoritative server | resolved, 5.6.7.8 |
| Tunnel and exit over IPv6 (`tests/test_exit.py`, phase 11): AAAA given out by the sinkhole, redirected with ip6tables, carried to the exit, dialled from there | 30,000 bytes out and back exact; before the AAAA was given out, and for an address never given out, nothing got through; the target saw the exit, not the client |
| Cluster over IPv6 on two lab nodes (102, 103), `fd00:78::2` and `fd00:78::3`: the second node's only upstream is `hdgl://fd00:78::2` | three names resolved; with the first node stopped, a new name failed (SERVFAIL), so the path was the IPv6 one; the same with `ZH_SEAL=1` (sealed link on `[fd00:78::3]:9912`) resolved |
| Gateway script on the test gateway, IPv6 from the LAN client (103) to a server outside, through the gateway | no rules: connected in under 0.01 s; `V6=block`: refused in 1.05 s (host unreachable); `V6=stack`: refused, but the test address is private so it was not redirected, which is by design |
| IPv6-in-IPv4 (protocol 41) from the client out through the gateway | 2 packets dropped, counted |
| Whole test suite in a private namespace | all suites pass except `switching to iterative mode flushes the cache`, which fails the same way on the 0.05 build in a namespace with no route out (the resolver falls back to the forwarder at once there, where the test expects it to time out) |

Not measured: IPv6 throughput, a real LAN that advertises IPv6, the tunnel with a public IPv6 destination on the internet, mDNS, the pipe and Tor circuits over IPv6 (they are IPv4 only).

## Not measured

- Real recursive or forwarding lookups to the internet (no traffic left the three nodes), and DNSSEC validation latency.
- DNS throughput on the three nodes (the benchmark above ran on loopback on one machine).
- Hybrid pipe over a wide-area link with loss. Loss and reordering were tested only on loopback with simulated impairment.
- The hybrid pipe and the genome inside the daemon: they are not wired in.
