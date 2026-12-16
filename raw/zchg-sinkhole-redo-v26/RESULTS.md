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

## Not measured

- Real recursive or forwarding lookups to the internet (no traffic left the three nodes), and DNSSEC validation latency.
- DNS throughput on the three nodes (the benchmark above ran on loopback on one machine).
- Hybrid pipe over a wide-area link with loss. Loss and reordering were tested only on loopback with simulated impairment.
- The hybrid pipe and the genome inside the daemon: they are not wired in.
