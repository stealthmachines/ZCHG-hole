# ZCHG Sinkhole: experimental versions

Every earlier build of the ZCHG Sinkhole (a DNS sinkhole with DHCP, clustering and the HDGL mesh tunnel), each kept in its own zip, plus two patch files. The current release is not here: it is on the `v0.06` branch of this repository (and `v0.05`).

**These are experimental and historical.** Most are research steps: they were built to try one idea and are kept for the record, not for use. For a node you want to run, use the `v0.06` branch.

## License

Every zip carries the `LICENSE` of release v0.06 inside it, byte for byte, and the same text is the `LICENSE` file at the root of this branch. The two patch files begin with the same notice. In short, the text reads:

```
LICENSING - ALL LICENSING, AS APPLICABLE, for 'NGINX' original files retain their original licensing.

All files diverging at time of publication of this repo remain property of ZCHG.org persuant but not limited to - https://zchg.org/t/legal-notice-copyright-applicable-ip-and-licensing-read-me/440

This repo does not have the authority to usurp its parent licensing, that of https://zchg.org/t/legal-notice-copyright-applicable-ip-and-licensing-read-me/440
```

## What was changed to publish them

Each file here is a copy of the original, cleaned for public release: the maintainer's own server addresses, host names, key names, e-mail handle and the list of private strings were replaced by neutral examples (documentation addresses such as `203.0.113.10`, `192.168.1.x`, `example-host`), and notes that named the maintainer's test nodes by number now say "node A" and "node B". No source code was otherwise edited, so the zips are not byte-identical to the originals. Every file passed the public-release scanner (`tools/public_scan.sh`) before it was published.

## How the version numbers fit together

There are three kinds of number, and they are not the same thing:

- **Zip name** (`living-vN`, `redo-vN`, `zchg-sinkhole (N).zip`): the order in which the build was cut. `living-*` is the older line; `redo-*` is the clean rewrite that replaced it. Numbers within a line only go up.
- **Daemon version** (`ZH_VERSION` in `include/zchg_hole.h`, the "Daemon" column): what the daemon reports. It is 0.2.0, 0.3.0 or 0.4.0 in these zips. It is not bumped for every zip, so many zips share one daemon version.
- **Release version** (0.05, 0.06): the numbered releases on the `v0.05` and `v0.06` branches. They come after redo-v41 (0.05, tag redo-v41) and redo-v42 (0.06), and are not in this branch.

Where two zips hold exactly the same files, the table says so. "Files" counts the files inside the zip (some zips are a whole tree, some a single change).


## Public builds (sanitized, ready to deploy)

| Zip | Release tag | Daemon | Files | Size | Date | What it is |
|---|---|---|---|---|---|---|
| zchg-hole-public-v39.zip |  | 0.4.0 | 152 | 1,079 KB | 2026-12-15 | The sanitized public build of release redo-v39 (sources and a prebuilt daemon in bin/). |
| zchg-hole-public-v40.zip |  | 0.4.0 | 152 | 1,083 KB | 2026-12-15 | The sanitized public build of release redo-v40 (sources and a prebuilt daemon in bin/). **Same files as zchg-hole-public.zip.** |
| zchg-hole-public.zip |  | 0.4.0 | 152 | 1,083 KB | 2026-12-15 | The unversioned name the build script writes. **Same files as zchg-hole-public-v40.zip.** |

## The numbered zips, as first built (Dec 9 to Dec 10, before the lattice)

| Zip | Release tag | Daemon | Files | Size | Date | What it is |
|---|---|---|---|---|---|---|
| zchg-sinkhole (1).zip |  | 0.2.0 | 57 | 189 KB | 2026-12-09 20:32 | The first full build, in a folder `NGINX-HDGL-0.6-c`: DNS sinkhole, DHCP, HDGL tunnel, web dashboard, install and LXC scripts (57 files). Best use: The first install on a single node, to see the sinkhole running. |
| zchg-sinkhole (2).zip |  | 0.2.0 | 57 | 195 KB | 2026-12-09 20:48 | Dashboard and web fixes, README. Best use: Same as (1) with a working dashboard. |
| zchg-sinkhole (3).zip |  | 0.2.0 | 58 | 202 KB | 2026-12-09 21:13 | Adds `zh_hdglfwd.c`, the HDGL forwarder, and the core/transport changes around it. Best use: Forwarding queries over HDGL to another node. |
| zchg-sinkhole (4).zip |  | 0.2.0 | 61 | 214 KB | 2026-12-09 22:03 | Adds `zh_config.c` (settings in a file) and `.gitignore`. Best use: Running it from a config file instead of recompiling. |
| zchg-sinkhole (5).zip |  | 0.2.0 | 64 | 236 KB | 2026-12-10 01:30 | Adds `zh_cluster.c`, DHCPv6 and replication tests (20 files changed). Best use: Several nodes sharing DHCP leases. |
| zchg-sinkhole (6).zip |  | 0.2.0 | 65 | 242 KB | 2026-12-10 02:20 | Config, HTTP and dashboard fixes. Best use: The steadier cluster build after (5). |
| zchg-sinkhole (7).zip |  | 0.2.0 | 66 | 251 KB | 2026-12-10 03:01 | Adds `tests/test_iter.c`; changes `zh_iter.c`. Best use: Checking recursive resolution. |
| zchg-sinkhole (8).zip |  | 0.2.0 | 66 | 253 KB | 2026-12-10 06:02 | Fixes in `zh_iter.c` and its test. Best use: Recursion that holds up. |
| zchg-sinkhole (9).zip |  | 0.2.0 | 68 | 265 KB | 2026-12-10 06:32 | Adds DNSSEC and DoH tests; changes `zh_dnssec.c`. Best use: A validating resolver (DNSSEC) with DoH. |
| zchg-sinkhole (10).zip |  | 0.2.0 | 68 | 265 KB | 2026-12-10 06:49 | `install.sh` only. Best use: Just the install fix. |
| zchg-sinkhole (11).zip |  | 0.2.0 | 68 | 268 KB | 2026-12-10 07:22 | systemd service file, config and DNS fixes. Best use: Running as a service. |
| zchg-sinkhole (12).zip |  | 0.2.0 | 68 | 269 KB | 2026-12-10 07:30 | `install.sh` and the LXC-create script. Best use: Deploying into a Proxmox LXC. |
| zchg-sinkhole (13).zip |  | 0.2.0 | 135 | 525 KB | 2026-12-10 14:18 | The whole repository, flattened out of the `NGINX-HDGL-0.6-c` folder (93 C sources and headers against 47), plus a live cache-apply test. Best use: The full pre-lattice sinkhole, with the HDGL codec and tunnel sources in. **Same files as zchg-sinkhole (14).zip.** |
| zchg-sinkhole (14).zip |  | 0.2.0 | 135 | 525 KB | 2026-12-10 14:37 | Same contents as (13), packed again. Best use: Same as (13). **Same files as zchg-sinkhole (13).zip.** |

## Between the numbered zips and living-v0

| Zip | Release tag | Daemon | Files | Size | Date | What it is |
|---|---|---|---|---|---|---|
| zchg-sinkhole-living.zip |  | 0.3.0 | 75 | 379 KB | 2026-12-10 | The first delivery of living-v1: the same files as living-v1. **Same files as zchg-sinkhole-living-v1.zip.** |
| zchg-sinkhole.zip |  | 0.3.0 | 71 | 364 KB | 2026-12-10 | The same files as living-v0 (the last build before the lattice). **Same files as zchg-sinkhole-living-v0.zip.** |

## The living line (branch `hdgl-living-lattice`): living-v0 to living-v23

| Zip | Release tag | Daemon | Files | Size | Date | What it is |
|---|---|---|---|---|---|---|
| zchg-sinkhole-living-v0.zip | living-v0 | 0.3.0 | 71 | 364 KB | 2026-12-10 | A single plain sinkhole node: recursion that holds up under bursts of cold lookups. **Same files as zchg-sinkhole.zip.** |
| zchg-sinkhole-living-v1.zip | living-v1 | 0.3.0 | 75 | 379 KB | 2026-12-10 | The first lattice: a cluster of nodes that gossip and share one genome/fingerprint. **Same files as zchg-sinkhole-living.zip.** |
| zchg-sinkhole-living-v2.zip | living-v2 | 0.3.0 | 79 | 391 KB | 2026-12-11 | Authenticated tunnel frames between nodes (Tafel Phase 6/7 wire), 24 frames a request. |
| zchg-sinkhole-living-v3.zip | living-v3 | 0.3.0 | 81 | 398 KB | 2026-12-11 | Compressing bulk text and JSON between nodes (seven rungs plus a predictive residual). |
| zchg-sinkhole-living-v4.zip | living-v4 | 0.3.0 | 83 | 406 KB | 2026-12-11 | The general-purpose tunnel for new data, including behind NAT: cheapest on the wire (1.06x). Same code as redo-v1. **Same files as zchg-sinkhole-redo-v1.zip.** |
| zchg-sinkhole-living-v5.zip | living-v5 | 0.3.0 | 92 | 425 KB | 2026-12-11 | Prototype of the shared generator over raw UDP; kept for history. |
| zchg-sinkhole-living-v6.zip | living-v6 | 0.3.0 | 97 | 433 KB | 2026-12-11 | The same stream ported from Python to C: the first version to run as a real binary. |
| zchg-sinkhole-living-v7.zip | living-v7 | 0.3.0 | 97 | 437 KB | 2026-12-11 | Bulk transfers that must arrive intact (integrity fold, batched UDP, wider window). |
| zchg-sinkhole-living-v8.zip | living-v8 | 0.3.0 | 97 | 440 KB | 2026-12-11 | Node-to-node bulk transfer with live pacing (tested between node B and the VPS). |
| zchg-sinkhole-living-v9.zip | living-v9 | 0.3.0 | 97 | 443 KB | 2026-12-11 | Many small datagrams: trace sent once per datagram. |
| zchg-sinkhole-living-v10.zip | living-v10 | 0.3.0 | 97 | 446 KB | 2026-12-11 | Fastest bulk copy between two nodes holding the same library: 112 MB up in 5.6 s against about 44 s for TCP. |
| zchg-sinkhole-living-v11.zip | living-v11 | 0.3.0 | 102 | 465 KB | 2026-12-11 | A local browser pipe (hdgl_pipe): the first two-way pipe from a browser. |
| zchg-sinkhole-living-v12.zip | living-v12 | 0.3.0 | 111 | 477 KB | 2026-12-11 | Reference build of forum post 1271 (#2 to #4) exactly as written. |
| zchg-sinkhole-living-v13.zip | living-v13 | 0.3.0 | 120 | 492 KB | 2026-12-11 | First mated lattices over the internet (home to VPS). |
| zchg-sinkhole-living-v14.zip | living-v14 | 0.3.0 | 120 | 493 KB | 2026-12-11 | Links whose loss changes: strand amplitude and a pace that follows loss. |
| zchg-sinkhole-living-v15.zip | living-v15 | 0.3.0 | 120 | 493 KB | 2026-12-11 | Higher packet payload: 1,024 samples a packet. |
| zchg-sinkhole-living-v16.zip | living-v16 | 0.3.0 | 121 | 501 KB | 2026-12-11 | Browsing through the wave pipe (hdgl_mate_pipe). |
| zchg-sinkhole-living-v17.zip | living-v17 | 0.3.0 | 121 | 502 KB | 2026-12-11 | Denser waves with small blocks and a fresh spread on every resend. |
| zchg-sinkhole-living-v18.zip | living-v18 | 0.3.0 | 121 | 503 KB | 2026-12-11 | Strands on an even grid with a sender self-check. |
| zchg-sinkhole-living-v19.zip | living-v19 | 0.3.0 | 121 | 503 KB | 2026-12-11 | Reading a whole wave straight off its samples: the faster receiver. |
| zchg-sinkhole-living-v20.zip | living-v20 | 0.3.0 | 121 | 503 KB | 2026-12-11 | Mixed traffic: blocks sized to their data, 1 to 64 steps. |
| zchg-sinkhole-living-v21.zip | living-v21 | 0.3.0 | 122 | 505 KB | 2026-12-11 | Best live wave pipe on the wire: 1.47x, 64x64 grid, each step picks its spread. |
| zchg-sinkhole-living-v22.zip | living-v22 | 0.3.0 | 122 | 506 KB | 2026-12-12 | Private browsing through the wave pipe: the keyed lattice is the pipe's encryption. Last version of the old line. |
| zchg-sinkhole-living-v23.zip | living-v23 | 0.3.0 | 122 | 506 KB | 2026-12-14 | living-v22 with `test_stream` fixed: no divide by zero, and `apply` no longer reads an empty traffic table. Use instead of living-v22 |

## The redo line (branch `lattice-redo`): redo-v1 to redo-v41

| Zip | Release tag | Daemon | Files | Size | Date | What it is |
|---|---|---|---|---|---|---|
| zchg-sinkhole-redo-v23-versions.zip |  | 0.3.0 | 119 | 487 KB | 2026-12-14 | redo-v23 with the versioning files of that day: the only changed file is VERSIONS.md. |
| zchg-sinkhole-redo-v1.zip | redo-v1 | 0.3.0 | 83 | 406 KB | 2026-12-12 | The default for new data: the clean 1.06x tunnel codec on the Tafel wire. **Same files as zchg-sinkhole-living-v4.zip.** |
| zchg-sinkhole-redo-v2.zip | redo-v2 | 0.3.0 | 85 | 408 KB | 2026-12-12 | Same as redo-v1 with no OpenSSL HMAC in the tunnel: the lattice's own mix. |
| zchg-sinkhole-redo-v3.zip | redo-v3 | 0.3.0 | 88 | 413 KB | 2026-12-12 | Research only: atom stealth carrier (atoms read 8% to 52% wrong). |
| zchg-sinkhole-redo-v4.zip | redo-v4 | 0.3.0 | 91 | 416 KB | 2026-12-12 | Hiding that traffic exists: wave stealth carrier on the substrate's keyed mix (about 1 bit a frame). |
| zchg-sinkhole-redo-v5.zip | redo-v5 | 0.3.0 | 95 | 424 KB | 2026-12-12 | Reference implementation of the four posts' algebra (aether/): read this to check the math. |
| zchg-sinkhole-redo-v6.zip | redo-v6 | 0.3.0 | 98 | 428 KB | 2026-12-12 | Reference for the double-strand spiral wire (two bytes a point). |
| zchg-sinkhole-redo-v7.zip | redo-v7 | 0.3.0 | 98 | 429 KB | 2026-12-12 | Best wave wire for new data in the aether line (2.00x), if a header and tag are acceptable. |
| zchg-sinkhole-redo-v8.zip | redo-v8 | 0.3.0 | 101 | 433 KB | 2026-12-12 | Repeated bulk objects with a slot library (updates, repeated fetches): 0.269x. |
| zchg-sinkhole-redo-v9.zip | redo-v9 | 0.3.0 | 104 | 439 KB | 2026-12-14 | Repeated data, cheapest of all (0.111x): coupled 4096-bit strands plus successor links. Needs the library kept at both ends. |
| zchg-sinkhole-redo-v10.zip | redo-v10 | 0.3.0 | 101 | 434 KB | 2026-12-14 | Links where counters, headers and tags are unwanted: zero-header counterless tunnel that measures lost steps exactly (4.2x). |
| zchg-sinkhole-redo-v11.zip | redo-v11 | 0.3.0 | 105 | 441 KB | 2026-12-14 | The same counterless tunnel with the DNA instead of a library, for repeating traffic when no library may be kept (0.280x on repeats, 4.74x on new bytes). |
| zchg-sinkhole-redo-v12.zip | redo-v12 | 0.3.0 | 107 | 449 KB | 2026-12-14 | The hybrid: counterless ring tunnel with dense two-symbol steps and the DNA. Default for everything when no library may be kept: 2.40x new data, 0.139x repeats |
| zchg-sinkhole-redo-v13.zip | redo-v13 | 0.3.0 | 107 | 450 KB | 2026-12-14 | The hybrid with everything on the 4096-bit strand, the DNA's addresses included (v12 used a 64-bit ring for those). Same cost as v12: 2.40x new data, 0.145x repeats. Default pick when no library may be kept |
| zchg-sinkhole-redo-v14.zip | redo-v14 | 0.3.0 | 107 | 450 KB | 2026-12-14 | redo-v13 with a proof that it is first-party only: `make nothirdparty` checks the binary links only libc and libm and the source names no OpenSSL, HMAC, SHA-256 or zlib. Same numbers as v13. Default pick |
| zchg-sinkhole-redo-v15.zip | redo-v15 | 0.3.0 | 108 | 453 KB | 2026-12-14 | redo-v14 plus the dashboard presets: HA / Mesh with the v14 specs, Standalone (no peer), and Tor. Use for the sinkhole's one-click modes |
| zchg-sinkhole-redo-v16.zip | redo-v16 | 0.3.0 | 111 | 458 KB | 2026-12-14 | Zero is a state: `aether/total.h` (reduction by 0 gives the origin, inversion swaps 0 and infinity), the (0,0) origin on both rings, `origin_test`, `make ubsan`. Default pick; same numbers as v13 |
| zchg-sinkhole-hybrid.zip | redo-v17 | 0.3.0 | 114 | 464 KB | 2026-12-14 | The tri-emergent reference: `tri-emergent/` (AXIOMS.md, NOTES.md, split_test.py) read against the code, and the hybrid with its first live node B to VPS table. |
| zchg-sinkhole-axioms.zip | redo-v18 | 0.3.0 | 117 | 471 KB | 2026-12-14 | The axioms as law: `aether/axioms.c` (Z[i,phi], face, total reciprocation), `axioms_test` (A0 to A23), `make law`. |
| zchg-sinkhole-hybrid-pipe.zip | redo-v19 | 0.3.0 | 118 | 477 KB | 2026-12-14 | The hybrid over real UDP (`pipe_udp`): the origin frame (lock word 0x0000) and the infinite frame (0xFFFF); dense frames bounded to one packet (a stack overflow fixed). |
| zchg-sinkhole-zero-is-information.zip | redo-v20 | 0.3.0 | 118 | 478 KB | 2026-12-14 | Zero is information: the zero-class run frame (a byte and a length, 74 B for 1 MiB of zeros), packet-sized infinite frames, 343-step dense frames, DNA address cache, sparse 4096-bit multiply (3x faster). |
| zchg-sinkhole-carrier.zip | redo-v21 | 0.3.0 | 118 | 481 KB | 2026-12-14 | The carrier (forum 1094): integer-pair carrier in `axioms.c` (zp_*), tests K1 to K6; A12 read as adjacency, not identity. |
| zchg-sinkhole-high-fidelity-zero.zip | redo-v22 | 0.3.0 | 118 | 482 KB | 2026-12-14 | High-fidelity zero: balanced FIRE/WATER walks net to zero and carry 29 bits in 32 steps (tests Z1, Z2). |
| zchg-sinkhole-order-free.zip | redo-v23 | 0.3.0 | 119 | 485 KB | 2026-12-14 | Order does not matter: frame number and ring start step in each frame, any frame decodes alone, sliding window with selective resend. Live node B to VPS random 17 to 149 KiB/s. The default for the pipe. |
| zchg-sinkhole-redo-v24.zip | redo-v24 | 0.4.0 | 120 | 489 KB | 2026-12-14 | Daemon `ZH_VERSION` 0.3.0 to 0.4.0, and only the HA / Mesh preset changed (redo-v23 specs, same settings, text says the order-free pipe is not yet in the daemon), a gcc 15 build fix, and the three-way of the three nodes on 0.4.0 benchmarked (tri-emergent/NOTES.md section 12). |
| zchg-sinkhole-genome-keeps-learning.zip | redo-v25 | 0.4.0 | 121 | 496 KB | 2026-12-14 | The genome keeps learning between sessions and gets faster with use: saved with a checksum, the two ends compare fingerprints at the start (mismatch: both start empty), bounded table, memoised address walk. Live json-log 0.297x to 0.249x and 332 to 362 KiB/s over 3 sessions. |
| zchg-sinkhole-redo-v26.zip | redo-v26 | 0.4.0 | 126 | 508 KB | 2026-12-14 | Comprehensive test and benchmark (RESULTS.md); five wrong or timing-fragile tests fixed; `tools/zh_test_all.sh`, `tools/dns_bench.py`; the sanitized public build (`tools/make_public.sh` + `tools/public_scan.sh`, refuses to zip anything private); README, release notes and dashboard links updated. |
| zchg-sinkhole-redo-v27.zip | redo-v27 | 0.4.0 | 131 | 521 KB | 2026-12-14 | The hybrid pipe made secure with the tree's own keyed mix only: shared secret `PIPE_KEY`, mutual hello, per-session key, 12-byte tag on every datagram, encrypted frame bodies, public ring seed. `auth_test`, `conf_test`, `attack_test`; the first 32 output bytes of `ae4_mix` found not to diffuse. Not a proof: no outside analysis. |
| zchg-sinkhole-redo-v28.zip | redo-v28 | 0.4.0 | 131 | 523 KB | 2026-12-14 | The ring made fast with byte-identical output (proved by hash): read-out by exact addition, half-cost squaring, genome address as a sum of constants. First pass 3.4x, known traffic 4.5x faster; loopback keyed pipe 973 KiB/s on JSON log (was about 150). |
| zchg-sinkhole-redo-v29.zip | redo-v29 | 0.4.0 | 138 | 548 KB | 2026-12-14 | The hybrid pipe as a library (many peers, long-lived sessions, whole messages both ways, session renewal) and as an optional daemon transport for every cluster frame (`ZH_PIPE=1`, off by default; HTTP when no session); the tunnel's living libraries replaced by the genome. New tests: pipe_lib_test, test_pipe, test_pipe_dns, test_tunnel. |
| zchg-sinkhole-redo-v30.zip | redo-v30 | 0.4.0 | 139 | 558 KB | 2026-12-15 | The exit through the mesh tunnel (`ZH_TUNNEL_TRANSPARENT`, `ZH_TUNNEL_EXIT`): a LAN's TCP connections leave from another node, only to addresses the sinkhole answered for. New test: test_exit (own network namespace). |
| zchg-sinkhole-redo-v31.zip | redo-v31 | 0.4.0 | 140 | 564 KB | 2026-12-15 | Peers admitted by a converged digest, not an address (`ZH_CONVERGE`, ported from HDGL-fabric): signed `LOCK` frames, three digests within Hamming 3 to lock, a locked peer admitted from any address, a polling peer remembered as one that cannot be dialled; `ZH_CONCEAL` cover frames at one size and a steady pace. Off by default; not deployed. test_exit runs it with `ZH_CONVERGE_TEST=1`. |
| zchg-sinkhole-redo-v32.zip | redo-v32 | 0.4.0 | 142 | 572 KB | 2026-12-15 | Sealed links between nodes (`ZH_SEAL`, `ZH_SEAL_PORT`): every node-to-node connection is a keyed stream with no HTTP on the wire (hello, session key from the cluster secret, keystream from the tree's own mix); the daemon's HTTP and signed frames run inside unchanged. `test_exit` sniffs the wire and checks for readable HTTP. Live on node A and the VPS. Also `PRESETS.md`: every preset and switch, and what each is for. |
| zchg-sinkhole-redo-v33.zip | redo-v33 | 0.4.0 | 147 | 592 KB | 2026-12-15 | All presets in one C table (`src/zh_presets.c`, served at `/api/presets`) with a batch that loops through every preset and every ordered pair (`zchg_daemon --presets-test`, `make test_presets`); the dashboard's preset cards replaced by a Venn colour wheel (three circles: resolves itself, mesh, encrypted or hidden; third-party presets ringed; details on hover, Apply on click); a lightweight onion engine in C (`src/zh_onion.c`: up to six hops, layers of the keyed mix, no OpenSSL, no Tor network; `make test_onion`) behind `ZH_ONION`, `ZH_ONION_PORT`, `ZH_ONION_KEY`, which the Tor preset now switches on. |
| zchg-sinkhole-redo-v34.zip | redo-v34 | 0.4.0 | 147 | 599 KB | 2026-12-15 | Blend presets on the Venn wheel by dragging, and foresee dud configurations: drag a preset onto the blend dot to combine presets, drag the blend dot into a circle to add what it means, edit any value; a rule check in C (`/api/presets/check`, 14 rules grounded in the daemon's code) judges the result live as ok, warning or dud. `zchg_daemon --presets-space` judges all 64 combinations of recursion, DNSSEC, mesh, onion and upstream kind; the batch test (`--presets-test`) now has 9 checks. Found by it: Recursive (root hints) falls back to the default forwarders 1.1.1.1 and 9.9.9.9 unless the upstream list is cleared. |
| zchg-sinkhole-redo-v35.zip | redo-v35 | 0.4.0 | 147 | 602 KB | 2026-12-15 | The spider web is a control: drag a goal's point to say how much you want it and the daemon (`/api/presets/suggest`, in C) proposes the stacks of up to three presets that come closest, each judged by the dud check; Load into blend. Dud rules corrected against the daemon: an empty list or `none` leaves recursion on, and the new `no-resolver` dud covers recursion off with nowhere to ask. Batch test 10 checks; 64-combination map now 13 ok, 13 notes, 20 warnings, 18 duds. |
| zchg-sinkhole-redo-v36.zip | redo-v36 | 0.4.0 | 147 | 612 KB | 2026-12-15 | The pipe has a codec selector, `ZH_PIPE_CODEC` = hybrid, plain, spiral8 or wave (live; ends may differ), so the wave family is selectable between nodes: Spiral8 (2.3x) and the aether wave link (3.0x, each frame read back at the sender) join the hybrid. Seven new presets in the C table (four pipe codecs, Sealed, Converge, Transport off) in a second, transport group that composes with the DNS presets and never undoes them; new foresight rules. Also: any number of saved blends (diamonds on the Venn), the gamut (every blend of up to three presets, in every order, judged: `--presets-gamut`, `/api/presets/gamut`), and a ninth goal, Highly available. Batch test 13 checks. The newest. |
| zchg-sinkhole-redo-v37.zip | redo-v37 | 0.4.0 | 147 | 618 KB | 2026-12-15 | Blends that cannot be duds: every dud rule has a smallest fix in C (`repair_state`), so any stack of presets, in any order, can be mended into a usable blend (all 299 of the gamut, with and without peers); the numbers that cannot cause a dud (sync interval, cache lifetimes) are free to tune inside safe ranges, so the palette is a continuum; `/api/presets/repair`, `/api/presets/invent`, `/api/presets/gamut?safe=1`, `--presets-invent`; the dashboard mends as you blend, shows what it adjusted, tunes with sliders, offers a palette of new blends and "Invent from my web", and an Experimental mode toggle shows and allows the duds. Batch test now has 14 checks. |
| zchg-sinkhole-redo-v38.zip | redo-v38 | 0.4.0 | 150 | 629 KB | 2026-12-15 | Gentle recovery (`src/zh_recover.c`): a changed setting must let the node answer a first-party name within about a minute or the last known good configuration returns by itself (a crash loop reverts after a few starts, once, never in a loop; per node, never pushed to others); `/api/recover` and a dashboard strip with "Restore last known good now"; the one-command installer `install.sh` (install, join, peer, status, uninstall; no packages, no downloads; prebuilt program or build); the unit retries without limit; README Quick start rewritten; `tools/make_public.sh` can ship a prebuilt program (`PREBUILT=`). |
| zchg-sinkhole-redo-v39.zip | redo-v39 | 0.4.0 | 150 | 757 KB | 2026-12-16 | A preset is offered only if it works flawlessly on this node (Experimental mode shows the rest); transport presets stack; the safety net checks the peers; the dashboard restart fixed; the tunnel restart stall fixed (a process id per shared stream). |
| zchg-sinkhole-redo-v40.zip | redo-v40 | 0.4.0 | 150 | 759 KB | 2026-12-16 | Tor preset routes the node's own DoT and DoH lookups through a circuit of mesh peers (`ZH_ONION_HOPS`), relay keys derived from the cluster secret; fails closed. |
| zchg-sinkhole-redo-v41.zip | redo-v41 | 0.4.0 | 150 | 760 KB | 2026-12-16 | Release 0.05: a cleared tunnel peer stays cleared; Restore to a basic sinkhole beside Restore defaults; registry defaults and help corrected; documentation of every file, tab and setting. |

Note on redo-v41: the zip was cut before the release was relabelled 0.05, so its daemon still reports 0.4.0. The 0.05 release itself is the `v0.05` branch.


## Patch files

Plain `git diff` patches against the tree of the redo line at that point (apply with `git apply` or `patch -p1` from the tree root). They are two alternative changes to the same tree.

| File | What it is |
|---|---|
| variant-A-rotating-identity.patch | Variant A, rotating identity: adds `src/zh_ident.c` (with `ZH_IDENT=1` the source field of each frame is a coordinate that changes every minute, not the node address) and the changes that use it. |
| variant-B-convergence.patch | Variant B, convergence: adds `src/zh_converge.c` (with `ZH_CONVERGE=1` peers are admitted by a digest they converge on, not by an address) and the changes that use it. |

## Checking a download

Each zip is a plain zip archive; unpack it into its own empty folder and read its `README.md` and `VERSIONS.md` (from redo-v23 on) before running anything. Nothing here installs packages or downloads anything.

