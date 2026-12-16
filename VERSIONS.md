# ZCHG Hole versions

Each tag is a commit and each zip in `dist/` is `git archive` of that tag. `living-*` is the old line (branch `hdgl-living-lattice`, v0 on `master`). `redo-*` is the clean line (branch `lattice-redo`), the one the latest work is on.



## redo-v42 - version 0.06: IPv6

The release 0.06 (`ZH_VERSION "0.06"`): IPv6.

- **IPv6 across the board**, and a way to keep IPv6 from going around the node. See the README, "IPv6".
  - The root-hints resolver uses the 13 root servers over IPv6 as well as IPv4, takes AAAA glue, and uses a family only if this node has a route for it (`ZH_ITER_FAMILIES` forces the choice). New IPv6 case in `tests/test_iter.c`.
  - The tunnel and exit carry IPv6 destinations (`ZH_TUNNEL_V6=1` on the home node). New IPv6 phase in `tests/test_exit.py`: 30,000 bytes through the exit over IPv6 and back exact, an IPv6 address the sinkhole never answered for refused.
  - Cluster peers, sync, HDGL DNS forwarding, sealed links and the tunnel peer take IPv6 addresses (an IPv6 node is a 32-bit key in the 240/4 block inside, so the frame format is unchanged); the cluster listener is dual stack when `LN_BIND` is empty. Run on two lab nodes with `fd00::` addresses: a query forwarded between them over IPv6 resolved, plain and sealed, and failed when the peer was stopped.
  - `ZH_AAAA=0` gives no IPv6 answers. `scripts/zchg-gateway.sh` redirects LAN TCP to the tunnel and drops everything else, including 6in4, 6to4, ISATAP, Teredo, AYIYA and GRE, with IPv6 blocked (`V6=block`), redirected (`V6=stack`) or left alone (`V6=off`). Loads on a test gateway in all three modes; it was not run against a real LAN's IPv6 traffic.
  - Not IPv6: the hybrid pipe, mDNS discovery, Tor circuits and DHCPv4. Gossip cannot introduce an IPv6 peer.
  - `LN_BIND` default is now empty (both families); it was `0.0.0.0` in the registry.

## redo-v41 - version 0.05: a second restore, and a cleared tunnel peer stays cleared

This is the tag of release **0.05** (`ZH_VERSION "0.05"`; the engine files' own "v0.6" is the engine's version and is unchanged).

- **A cleared `ZH_TUNNEL_PEER` was put back.** With `ZH_TUNNEL_LISTEN` still set, tunnel start refused an empty peer, the daemon crash-looped three times and the safety net restored the last good configuration. It now logs "the tunnel entry stays off" and keeps running. Reproduced on the test gateway before the fix, and checked after: Restore, clear `ZH_PEERS` and `ZH_TUNNEL_PEER`, restart, both stay cleared and DNS answers.
- **Restore to a basic sinkhole** (preset `restore-all`): both groups reset, plus `ZH_PEERS`, `ZH_PIPE_PEERS` and every tunnel role cleared. Restore defaults is unchanged. 16 presets now.
- **Registry defaults** `LN_HTTP_PORT` and `ZH_PEER_PORT` corrected from 8443 to 8080; onion help text corrected.
- **Self-test** no longer depends on the node's own cluster secret.
- **Docs.** README: every file, every dashboard tab, every setting; PRESETS.md updated to 16 presets; RESULTS.md section 6.

## redo-v40 - the Tor preset routes something

- **ZH_ONION_HOPS** (0 to 3): this node's own upstream DoT and DoH connections leave through a circuit of that many mesh peers (the last is the exit: the tunnel peer when there is one) instead of being dialled directly, so the resolver company sees the exit's address. If no circuit can be built the query fails; it never goes out directly. A peer that does not run the relay is skipped.
- **No keys to hand around.** When ZH_ONION_KEY is empty, each node's relay key is derived from the cluster secret and the node's address, so a client that shares the secret can build a circuit through any peer. Relay and circuit use the tree's own keyed mix, no OpenSSL in the circuit and no Tor network. (The DoT/DoH session itself still uses TLS, as before.)
- The **Tor** preset sets ZH_ONION=1 and ZH_ONION_HOPS=2; it needs two peers that run the relay (it is a dud without peers, so it shows only in Experimental mode on a lone node). The relay port (ZH_ONION_PORT, 9950) must be reachable between the peers.
- Tested: names answered through a two-hop circuit; a first hop that does not run the relay was skipped; with the middle relay stopped the query failed (SERVFAIL) and no connection to a resolver port left the gateway.
- Limits that remain: no forward secrecy, no end-to-end integrity inside the circuit, no padding or cover traffic (see zh_onion.c). The relay port on the VPS is open to the home address only.

## redo-v39 - a preset is offered only if it works flawlessly on this node

Found by testing as a real gateway user (a client using one node as its gateway and its DNS), not through the API alone:

- **A codec preset switched sealing off.** Transport presets reset their whole group first, so choosing a codec on a sealed node turned sealing off and cut it from its peers. Transport presets now set only their own keys and stack (sealed + a codec + converge).
- **The safety net looked at DNS only.** It now also checks that the peers (and the tunnel peer) still answer a real exchange, and undoes a change after which none does while some did before.
- **The restart stall (found in the tunnel).** A restarted gateway numbers its streams from 1 again and starts its shared genome from empty, but the exit kept the old process's genome and record numbers, so every record of the new process looked like a duplicate and fetches hung until the exit restarted. A new process id in each shared OPEN now starts the shared genome again on both halves and closes the old process's streams; an OPEN for a stream id already in use closes the stale one. Tested: the gateway restarted four times in a row after an exit restart, every fetch returned 200.
- **"Restart service now" works.** The daemon is not root and could not call systemctl (Access denied); it now exits with status 75 and the service manager starts it again.
- **Availability.** Every preset has a status on the node it runs on: ok, warn, or experimental. Experimental means: the foresight check calls it a dud here; it would change sealing, the pipe or converge on a node that has peers or a tunnel (the peers would not change with it); or it is not verified to do what it says (Tor: the relay only listens, nothing routes through it). The dashboard shows experimental presets only with Experimental mode on; `POST /api/presets/apply` (id, exp) refuses them otherwise, and applies the others itself, from what the node runs now.
- Tested live behind a gateway (client, wget, 67 KB through the tunnel): Recursive, Mesh, Standalone, Restore, Sealed, DoH, DoT and Recursive + DNSSEC (real names answer; dnssec-failed.org is refused with DNSSEC on). The pipe, converge and transport-off presets also applied without breaking the gateway, but they change how this node talks to its peers, so they stay behind Experimental on a node that has peers.

## Now (2026-12-15)

Newest tag: **redo-v38** (branch `lattice-redo`, local only, never pushed). Running on the sandbox: the VPS (own recursion, exit node) and a home node (home gateway) on redo-v32 with `ZH_SEAL=1` (redo-v33 is built and tested locally, not deployed), the hybrid pipe and the tunnel; a home node is an older build. redo-v31 (`ZH_CONVERGE`, `ZH_CONCEAL`) is tested but not deployed. Presets and switches: `PRESETS.md`. Test summary: `RESULTS.md`.

## Ranking by effective bandwidth

Wire cost = bytes on the wire per byte of data, lower is better. Every number below was measured in this project; a blank means it was not measured, not that it is zero. The tests differ (a captured browsing stream, a live pipe, a simulated lossy link), so read the rank within a column, and read the notes.

### New data (nothing seen before)

| Rank | Version | Wire cost | What carries it | Note |
|---|---|---|---|---|
| 1 | redo-v1 (= living-v4) | 1.06x (random 105.9%); text 0.51x, JSON 0.53x, zeros 0.002x | digital codec: STEP words on ladder ticks, Tafel wire | captured browsing stream, 3060 KiB; the best on new data, and it is digital |
| 2 | living-v22 (= v21 wire) | 1.47x | mated lattices: 64x64 grid, 31 strands x 12 bits per step | live between home and the VPS, 1074 zip identical to a direct fetch; digital bytes shaped as waves |
| 3 | redo-v7 | 2.00x | spiral8, 128 angles x 4 radii a strand point | simulated, 5% loss, 0 wrong of 285,024 bytes; carries a CRC-like tag and a frame count |
| 4 | redo-v8, redo-v9 | 2.22x | spiral8 + (v9) 4096-bit coupled strands | same test; v9 adds the successor-learning library |
| 5 | redo-v6 | 2.26x | spiral8, 128 -> 64 angles | same test |
| 6 | redo-v5 | 2.52x | aether wave link, 31 strands x 32 phases x 4 sizes | same test |
| 7 | redo-v10 | about 4.2x (4.7 B per 9 bits) | z8 counterless tunnel, the second strand repeats the first as its check | no counter, no length, no tag, no ack; the price of that |
| 8 | redo-v11 | 4.74x | z8 + the DNA | same wire as v10; the DNA only helps when bytes repeat |
| 9 | redo-v4 | 1,170x to 2,300x | wave stealth carrier (white noise, strand waves) | a hiding channel, not a fast one; 28 strands x 4 phases = 0.875 bits a frame, 0 wrong |
| 10 | redo-v3 | 6,554x to 52,429x | atom stealth carrier | atoms read 8% to 52% wrong; superseded by v4 |

### Repeated data (what the other end has already seen)

| Rank | Version | Wire cost | What remembers it | Note |
|---|---|---|---|---|
| 1 | redo-v9 | 0.111x (20 KB object, 20 times); 0.566x (100 KB, 4 passes, 1% changed) | slots plus learned successor links | 5% loss, 0 wrong; a library the two ends keep, removed in v10 at your direction |
| 2 | redo-v8 | 0.269x; 0.676x | slots, no successor links | same test |
| 3 | redo-v11 | 0.280x; 1.36x; word stream 1.57x | the DNA: invariants at ring addresses, no store of chunks | no library, no ack word; new bytes cost 4.7x, which is why it ranks below v9 here |
| 4 | living-v22 / v21 | 0.74x on a repeat of a browsing fetch | hdgl libraries (the old engine) | 79% of plain bytes held on the first fetch, 99.96% on a repeat; libraries held 1.15% of the TLS stream |

Plainly: on new data the digital codec (redo-v1) still costs the least on the wire, and the best wave carrier is living-v22 at 1.47x. On repeated data the library in redo-v9 is cheapest, 0.111x. The counterless tunnel with the DNA (redo-v11) is the one with no counter, no length, no tag, no ack and no library, and it is 4.7x on new data.

### The hybrid, live between node B and the VPS (redo-v17 to redo-v23)

Wire cost and speed on the real link (63 ms round trip, 0 loss), as `pipe_udp` measured them. Sizes differ by row (256 KiB, then 1 MiB), so read down a column for the trend, and do not read this table against the ones above (different tests).

| Version | random | blocklist | json-log | repeat | zeros | Speed (random / json-log) |
|---|---|---|---|---|---|---|
| redo-v17 | 2.40x | 0.99x | 0.39x | 0.67x | 0.03x | 6 to 33 KiB/s |
| redo-v19 | 1.27x | | | 0.38x | 0.016x | |
| redo-v20 | 1.08x | 1.06x | 0.38x | 0.32x | 0.0012x | 15 to 39 KiB/s |
| redo-v23 | 1.03x | 0.82x | 0.30x | 0.13x | 74 B for 1 MiB | 149 / 80 KiB/s (window 64; stop-and-wait was 17 / 27) |

What binds now (redo-v23): random is near the one-socket send rate; the compressible kinds hold at 75 to 80 KiB/s whatever the window, which points at the genome (one sequential chain), not the link. Not yet measured separately.

## Features by version (what each added, newest last)

| Feature | Since | Where |
|---|---|---|
| Digital codec on the Tafel wire (1.06x on new data) | redo-v1 | `src/zh_tunnel.c`, `hdgl/` |
| Keyed lattice mix instead of HMAC in the tunnel | redo-v2 | aether |
| Double-strand spiral wire, 4096-bit coupled strands | redo-v6, v9 | `aether/` |
| Counterless tunnel (z8): no counter, length, tag or ack; HEAL measures lost steps | redo-v10 | `aether/z8.*` |
| The DNA: invariants at ring addresses, no library kept | redo-v11 | `aether/dna.*` |
| Dense steps: two 9-bit symbols a step, a 9-bit group check | redo-v12 | `z8d_*` |
| Everything on the 4096-bit strand, DNA addresses included | redo-v13 | `aether/ae4.*` |
| `make nothirdparty`: libc and libm only | redo-v14 | `aether/Makefile` |
| Dashboard presets: HA / Mesh, Standalone, Tor | redo-v15 | `web/` |
| Zero is a state: total reduction, inversion swaps 0 and infinity | redo-v16 | `aether/total.h` |
| Axioms as law: `make law` runs the A0 to A23 checks | redo-v18 | `aether/axioms.*` |
| Origin frame (0x0000) and infinite frame (0xFFFF), the two ends of the lock word | redo-v19 | `aether/pipe_udp.c` |
| Zero-class run frame: a byte and a length in the face (zeros cost 74 B per MiB) | redo-v20 | `aether/pipe_udp.c` |
| Packet-sized infinite frames, 343-step dense frames, DNA address cache, sparse multiply | redo-v20 | `z8.c`, `dna.c`, `ae4.c` |
| Integer-pair carrier: inversion is a swap, T(0) = infinity | redo-v21 | `aether/axioms.*` (zp_*) |
| High-fidelity zero: balanced walks net to zero and keep their path (29 bits in 32 steps) | redo-v22 | `axioms_test.c` (Z1, Z2) |
| Order does not matter: frame number and ring start step, reorder buffer, sliding window, selective resend | redo-v23 | `aether/pipe_udp.c`, `make pipe_test` |
| Node health check: service, version, secret fingerprint, tunnel, DNS binding, firewall, disk, memory, stale test processes; read-only, prints no secret | redo-v24 | `tools/zh_health.sh` |
| Genome kept between sessions (checksummed file, fingerprint handshake, bounded), memoised address walk (known traffic 3 to 11x faster) | redo-v25 | `aether/dna.*`, `dna_persist_test`, `pipe_udp` (PIPE_GENOME) |
| One command to run every test; DNS throughput and latency benchmark with verified answers | redo-v26 | `tools/zh_test_all.sh`, `tools/dns_bench.py`, `RESULTS.md` |
| Sanitized public release: builds from git, neutralises node names, scans, refuses to ship anything private | redo-v26 | `tools/make_public.sh`, `tools/public_scan.sh` |
| Authenticated, encrypted hybrid pipe (shared secret, mutual hello, per-datagram tag, keystream, replay-proof across sessions) | redo-v27 | `aether/pipe_auth.h`, `auth_test`, `conf_test`, `attack_test` |
| The ring made fast, byte-identical output (read-out by exact addition, half-cost squaring); keyed pipe 973 KiB/s on JSON log | redo-v28 | `aether/ae4.c`, `dna.c` |
| The hybrid pipe as a library (many peers, long sessions, whole messages) and as an optional daemon transport for cluster frames (`ZH_PIPE=1`) | redo-v29 | `aether/pipe_lib.c`, `src/zh_pipe.c`, `test_pipe` |
| The exit through the mesh tunnel: a LAN's TCP leaves from another node, only to addresses the sinkhole answered for (`ZH_TUNNEL_TRANSPARENT`, `ZH_TUNNEL_EXIT`) | redo-v30 | `src/zh_tunnel.c`, `tests/test_exit.py` |
| Peers admitted by a converged digest, not an address; cover frames at one size (`ZH_CONVERGE`, `ZH_CONCEAL`) | redo-v31 | `src/zh_converge.c` |
| Sealed links between nodes: a keyed stream with no HTTP on the wire (`ZH_SEAL`, `ZH_SEAL_PORT`) | redo-v32 | `src/zh_seal.c` |
| All presets in one C table with a batch test over every preset and ordered pair; Venn colour wheel in the dashboard | redo-v33 | `src/zh_presets.c`, `web/dashboard.html`, `make test_presets` |
| redo-v34 | dist/zchg-sinkhole-redo-v34.zip | this zip | 2026-12-15 | Blend presets on the Venn wheel by dragging, and foresee dud configurations: drag a preset onto the blend dot to combine presets, drag the blend dot into a circle to add what it means, edit any value; a rule check in C (`/api/presets/check`, 14 rules grounded in the daemon's code) judges the result live as ok, warning or dud. `zchg_daemon --presets-space` judges all 64 combinations of recursion, DNSSEC, mesh, onion and upstream kind; the batch test (`--presets-test`) now has 9 checks. Found by it: Recursive (root hints) falls back to the default forwarders 1.1.1.1 and 9.9.9.9 unless the upstream list is cleared. |
| redo-v35 | dist/zchg-sinkhole-redo-v35.zip | this zip | 2026-12-15 | The spider web is a control: drag a goal's point to say how much you want it and the daemon (`/api/presets/suggest`, in C) proposes the stacks of up to three presets that come closest, each judged by the dud check; Load into blend. Dud rules corrected against the daemon: an empty list or `none` leaves recursion on, and the new `no-resolver` dud covers recursion off with nowhere to ask. Batch test 10 checks; 64-combination map now 13 ok, 13 notes, 20 warnings, 18 duds. |
| redo-v36 | dist/zchg-sinkhole-redo-v36.zip |  | 2026-12-15 | The pipe has a codec selector, `ZH_PIPE_CODEC` = hybrid, plain, spiral8 or wave (live; ends may differ), so the wave family is selectable between nodes: Spiral8 (2.3x) and the aether wave link (3.0x, each frame read back at the sender) join the hybrid. Seven new presets in the C table (four pipe codecs, Sealed, Converge, Transport off) in a second, transport group that composes with the DNS presets and never undoes them; new foresight rules. Also: any number of saved blends (diamonds on the Venn), the gamut (every blend of up to three presets, in every order, judged: `--presets-gamut`, `/api/presets/gamut`), and a ninth goal, Highly available. Batch test 13 checks. The newest. |
| redo-v37 | dist/zchg-sinkhole-redo-v37.zip |  | 2026-12-15 | Blends that cannot be duds: every dud rule has a smallest fix in C (`repair_state`), so any stack of presets, in any order, can be mended into a usable blend (all 299 of the gamut, with and without peers); the numbers that cannot cause a dud (sync interval, cache lifetimes) are free to tune inside safe ranges, so the palette is a continuum; `/api/presets/repair`, `/api/presets/invent`, `/api/presets/gamut?safe=1`, `--presets-invent`; the dashboard mends as you blend, shows what it adjusted, tunes with sliders, offers a palette of new blends and "Invent from my web", and an Experimental mode toggle shows and allows the duds. Batch test now has 14 checks. |
| redo-v38 | dist/zchg-sinkhole-redo-v38.zip | this zip | 2026-12-15 | Gentle recovery (`src/zh_recover.c`): a changed setting must let the node answer a first-party name within about a minute or the last known good configuration returns by itself (a crash loop reverts after a few starts, once, never in a loop; per node, never pushed to others); `/api/recover` and a dashboard strip with "Restore last known good now"; the one-command installer `install.sh` (install, join, peer, status, uninstall; no packages, no downloads; prebuilt program or build); the unit retries without limit; README Quick start rewritten; `tools/make_public.sh` can ship a prebuilt program (`PREBUILT=`). |
| redo-v39 | dist/zchg-sinkhole-redo-v39.zip |  | 2026-12-16 | A preset is offered only if it works flawlessly on this node (Experimental mode shows the rest); transport presets stack; the safety net checks the peers; the dashboard restart fixed; the tunnel restart stall fixed (a process id per shared stream). |
| redo-v40 | dist/zchg-sinkhole-redo-v40.zip |  | 2026-12-16 | Tor preset routes the node's own DoT and DoH lookups through a circuit of mesh peers (`ZH_ONION_HOPS`), relay keys derived from the cluster secret; fails closed. |
| redo-v41 | dist/zchg-sinkhole-redo-v41.zip |  | 2026-12-16 | Release 0.05: a cleared tunnel peer stays cleared; Restore to a basic sinkhole beside Restore defaults; registry defaults and help corrected; documentation of every file, tab and setting. |
| Onion engine: circuits of up to six hops over layered keyed mix (`ZH_ONION`), relay in the daemon, client library and test | redo-v33 | `src/zh_onion.c`, `src/zh_onion_node.c`, `make test_onion` |
| Drag-and-blend presets on the Venn wheel; a live dud check over a proposed configuration, and a map of all 64 mode combinations | redo-v34 | `src/zh_presets.c`, `web/dashboard.html`, `--presets-space` |
| Pipe codec selector (hybrid, plain, Spiral8, aether wave) and the transport presets | redo-v36 | `aether/pipe_lib.c`, `src/zh_presets.c`, `ZH_PIPE_CODEC` |
| Gentle recovery (last known good config, self-test of a change) | redo-v38 | `src/zh_recover.c`, `tests/test_recover.sh` |
| Mended blends, palette, tuning sliders and Experimental mode | redo-v37 | `src/zh_presets.c` (`repair_state`, `zh_presets_invent_json`), `web/dashboard.html` |
| redo-v33 | dist/zchg-sinkhole-redo-v33.zip | this zip | 2026-12-15 | All presets in one C table (`src/zh_presets.c`, served at `/api/presets`) with a batch that loops through every preset and every ordered pair (`zchg_daemon --presets-test`, `make test_presets`); the dashboard's preset cards replaced by a Venn colour wheel (three circles: resolves itself, mesh, encrypted or hidden; third-party presets ringed; details on hover, Apply on click); a lightweight onion engine in C (`src/zh_onion.c`: up to six hops, layers of the keyed mix, no OpenSSL, no Tor network; `make test_onion`) behind `ZH_ONION`, `ZH_ONION_PORT`, `ZH_ONION_KEY`, which the Tor preset now switches on. |

Dashboard presets and daemon switches, version by version: see `PRESETS.md`. The daemon itself is `ZH_VERSION` 0.4.0 in `include/zchg_hole.h` (0.3.0 until redo-v24).

## Your numbered zips, as they are (not renamed)

These are the files you already have in Downloads, `zchg-sinkhole (1).zip` to `zchg-sinkhole (14).zip`. They come before the tagged versions: they are the sinkhole as first built (Dec 9 to Dec 10), when it was one flat set of C files with no lattice. Dates are the files' own times (UTC). What each is, and its best use, is read from what changed in it against the one before, nothing more.

| File | Date | What changed | Best use |
|---|---|---|---|
| zchg-sinkhole (1).zip | Dec 9 20:32 | The first full build, in a folder `NGINX-HDGL-0.6-c`: DNS sinkhole, DHCP, HDGL tunnel, web dashboard, install and LXC scripts (57 files) | The first install on a single node, to see the sinkhole running |
| zchg-sinkhole (2).zip | Dec 9 20:48 | Dashboard and web fixes, README | Same as (1) with a working dashboard |
| zchg-sinkhole (3).zip | Dec 9 21:13 | Adds `zh_hdglfwd.c`, the HDGL forwarder, and the core/transport changes around it | Forwarding queries over HDGL to another node |
| zchg-sinkhole (4).zip | Dec 9 22:03 | Adds `zh_config.c` (settings in a file) and `.gitignore` | Running it from a config file instead of recompiling |
| zchg-sinkhole (5).zip | Dec 10 01:30 | Adds `zh_cluster.c`, DHCPv6 and replication tests (20 files changed) | Several nodes sharing DHCP leases |
| zchg-sinkhole (6).zip | Dec 10 02:20 | Config, HTTP and dashboard fixes | The steadier cluster build after (5) |
| zchg-sinkhole (7).zip | Dec 10 03:01 | Adds `tests/test_iter.c`; changes `zh_iter.c` | Checking recursive resolution |
| zchg-sinkhole (8).zip | Dec 10 06:02 | Fixes in `zh_iter.c` and its test | Recursion that holds up |
| zchg-sinkhole (9).zip | Dec 10 06:32 | Adds DNSSEC and DoH tests; changes `zh_dnssec.c` | A validating resolver (DNSSEC) with DoH |
| zchg-sinkhole (10).zip | Dec 10 06:49 | `install.sh` only | Just the install fix |
| zchg-sinkhole (11).zip | Dec 10 07:22 | systemd service file, config and DNS fixes | Running as a service |
| zchg-sinkhole (12).zip | Dec 10 07:30 | `install.sh` and the LXC-create script | Deploying into a Proxmox LXC |
| zchg-sinkhole (13).zip | Dec 10 14:18 | The whole repository, flattened out of the `NGINX-HDGL-0.6-c` folder (93 C sources and headers against 47), plus a live cache-apply test | The full pre-lattice sinkhole, with the HDGL codec and tunnel sources in |
| zchg-sinkhole (14).zip | Dec 10 14:37 | Same contents as (13), packed again | Same as (13) |

## The five in the project library, after (14)

I opened these read-only and compared each with the one before. They sit between (14) and living-v0, in this order, and carry on the same sinkhole.

| File | Date | What changed | Best use |
|---|---|---|---|
| zchg-sinkhole.zip (288,349 B) | Dec 10 15:41 | Against (14): 9 files changed, in DNS, DNSSEC, core, config and the LXC script | The DNSSEC and config fixes after (14) |
| zchg-sinkhole-20261210T155622-6f0e.zip | Dec 10 15:56 | Dashboard and API changes (3 files) | The dashboard and API as they stood then |
| zchg-sinkhole-20261210T172301-acc5.zip | Dec 10 17:23 | Adds the two logo images; dashboard and header changes | The branded dashboard |
| zchg-sinkhole-20261210T174057-efda.zip | Dec 10 17:40 | One file only: `src/zh_tls.c` | The TLS fix, nothing else |
| zchg-sinkhole-20261210T183610-5fbc.zip | Dec 10 18:36 | Iterator, worker, config, core and DNS fixes. All 71 of its files are identical to living-v0 | The last build before the lattice: the same as living-v0 |

The `zchg-sinkhole.zip` in the repo's `dist/` folder is a different file (372,558 B): it holds the same files as the 18:36 zip above.

## The tagged versions

One line per tag, oldest first. `living-*` is the old line (branch `hdgl-living-lattice`), `redo-*` the clean line (branch `lattice-redo`). Commit is the tag's own; each zip is `git archive` of it. Names are unchanged from your numbered zips (below).

| Version | Zip | Commit | Date | Best use |
|---|---|---|---|---|
| living-v0 | dist/zchg-sinkhole-living-v0.zip | 2909bcd | 2026-12-10 | A single plain sinkhole node: recursion that holds up under bursts of cold lookups. |
| living-v1 | dist/zchg-sinkhole-living-v1.zip | f35e3ff | 2026-12-10 | The first lattice: a cluster of nodes that gossip and share one genome/fingerprint. |
| living-v2 | dist/zchg-sinkhole-living-v2.zip | d2f7243 | 2026-12-11 | Authenticated tunnel frames between nodes (Tafel Phase 6/7 wire), 24 frames a request. |
| living-v3 | dist/zchg-sinkhole-living-v3.zip | ffcc88f | 2026-12-11 | Compressing bulk text and JSON between nodes (seven rungs plus a predictive residual). |
| living-v4 | dist/zchg-sinkhole-living-v4.zip | c797c4d | 2026-12-11 | The general-purpose tunnel for new data, including behind NAT: cheapest on the wire (1.06x). Same code as redo-v1. |
| living-v5 | dist/zchg-sinkhole-living-v5.zip | 6c97b1e | 2026-12-11 | Prototype of the shared generator over raw UDP; kept for history. |
| living-v6 | dist/zchg-sinkhole-living-v6.zip | 9ff0dbd | 2026-12-11 | The same stream ported from Python to C: the first version to run as a real binary. |
| living-v7 | dist/zchg-sinkhole-living-v7.zip | 22ddcfd | 2026-12-11 | Bulk transfers that must arrive intact (integrity fold, batched UDP, wider window). |
| living-v8 | dist/zchg-sinkhole-living-v8.zip | 7f06bd2 | 2026-12-11 | Node-to-node bulk transfer with live pacing (tested between node B and the VPS). |
| living-v9 | dist/zchg-sinkhole-living-v9.zip | 208c635 | 2026-12-11 | Many small datagrams: trace sent once per datagram. |
| living-v10 | dist/zchg-sinkhole-living-v10.zip | 9d34284 | 2026-12-11 | Fastest bulk copy between two nodes holding the same library: 112 MB up in 5.6 s against about 44 s for TCP. |
| living-v11 | dist/zchg-sinkhole-living-v11.zip | 60c433b | 2026-12-11 | A local browser pipe (hdgl_pipe): the first two-way pipe from a browser. |
| living-v12 | dist/zchg-sinkhole-living-v12.zip | 336e3f4 | 2026-12-11 | Reference build of forum post 1271 (#2 to #4) exactly as written. |
| living-v13 | dist/zchg-sinkhole-living-v13.zip | 1ee8ea5 | 2026-12-11 | First mated lattices over the internet (home to VPS). |
| living-v14 | dist/zchg-sinkhole-living-v14.zip | 4254c41 | 2026-12-11 | Links whose loss changes: strand amplitude and a pace that follows loss. |
| living-v15 | dist/zchg-sinkhole-living-v15.zip | ebe61c1 | 2026-12-11 | Higher packet payload: 1,024 samples a packet. |
| living-v16 | dist/zchg-sinkhole-living-v16.zip | d891291 | 2026-12-11 | Browsing through the wave pipe (hdgl_mate_pipe). |
| living-v17 | dist/zchg-sinkhole-living-v17.zip | 65ed39e | 2026-12-11 | Denser waves with small blocks and a fresh spread on every resend. |
| living-v18 | dist/zchg-sinkhole-living-v18.zip | a3659ea | 2026-12-11 | Strands on an even grid with a sender self-check. |
| living-v19 | dist/zchg-sinkhole-living-v19.zip | 9d1eccd | 2026-12-11 | Reading a whole wave straight off its samples: the faster receiver. |
| living-v20 | dist/zchg-sinkhole-living-v20.zip | 50ed131 | 2026-12-11 | Mixed traffic: blocks sized to their data, 1 to 64 steps. |
| living-v21 | dist/zchg-sinkhole-living-v21.zip | db91a13 | 2026-12-11 | Best live wave pipe on the wire: 1.47x, 64x64 grid, each step picks its spread. |
| living-v22 | dist/zchg-sinkhole-living-v22.zip | 33c8e3a | 2026-12-12 | Private browsing through the wave pipe: the keyed lattice is the pipe's encryption. Last version of the old line. |
| living-v23 | dist/zchg-sinkhole-living-v23.zip | 93b2b37 | 2026-12-14 | living-v22 with `test_stream` fixed: no divide by zero, and `apply` no longer reads an empty traffic table. Use instead of living-v22 |
| redo-v1 | dist/zchg-sinkhole-redo-v1.zip | 57d353c | 2026-12-12 | The default for new data: the clean 1.06x tunnel codec on the Tafel wire. |
| redo-v2 | dist/zchg-sinkhole-redo-v2.zip | 167db8c | 2026-12-12 | Same as redo-v1 with no OpenSSL HMAC in the tunnel: the lattice's own mix. |
| redo-v3 | dist/zchg-sinkhole-redo-v3.zip | 8d97680 | 2026-12-12 | Research only: atom stealth carrier (atoms read 8% to 52% wrong). |
| redo-v4 | dist/zchg-sinkhole-redo-v4.zip | f9a7d36 | 2026-12-12 | Hiding that traffic exists: wave stealth carrier on the substrate's keyed mix (about 1 bit a frame). |
| redo-v5 | dist/zchg-sinkhole-redo-v5.zip | 2d33970 | 2026-12-12 | Reference implementation of the four posts' algebra (aether/): read this to check the math. |
| redo-v6 | dist/zchg-sinkhole-redo-v6.zip | f628df6 | 2026-12-12 | Reference for the double-strand spiral wire (two bytes a point). |
| redo-v7 | dist/zchg-sinkhole-redo-v7.zip | ee797d4 | 2026-12-12 | Best wave wire for new data in the aether line (2.00x), if a header and tag are acceptable. |
| redo-v8 | dist/zchg-sinkhole-redo-v8.zip | aaab1ce | 2026-12-12 | Repeated bulk objects with a slot library (updates, repeated fetches): 0.269x. |
| redo-v9 | dist/zchg-sinkhole-redo-v9.zip | 64056fc | 2026-12-14 | Repeated data, cheapest of all (0.111x): coupled 4096-bit strands plus successor links. Needs the library kept at both ends. |
| redo-v10 | dist/zchg-sinkhole-redo-v10.zip | daf46f7 | 2026-12-14 | Links where counters, headers and tags are unwanted: zero-header counterless tunnel that measures lost steps exactly (4.2x). |
| redo-v11 | dist/zchg-sinkhole-redo-v11.zip | 215d5cf | 2026-12-14 | The same counterless tunnel with the DNA instead of a library, for repeating traffic when no library may be kept (0.280x on repeats, 4.74x on new bytes). |
| redo-v12 | dist/zchg-sinkhole-redo-v12.zip | 199f643 | 2026-12-14 | The hybrid: counterless ring tunnel with dense two-symbol steps and the DNA. Default for everything when no library may be kept: 2.40x new data, 0.139x repeats |
| redo-v13 | dist/zchg-sinkhole-redo-v13.zip | a819986 | 2026-12-14 | The hybrid with everything on the 4096-bit strand, the DNA's addresses included (v12 used a 64-bit ring for those). Same cost as v12: 2.40x new data, 0.145x repeats. Default pick when no library may be kept |
| redo-v14 | dist/zchg-sinkhole-redo-v14.zip | 408e19f | 2026-12-14 | redo-v13 with a proof that it is first-party only: `make nothirdparty` checks the binary links only libc and libm and the source names no OpenSSL, HMAC, SHA-256 or zlib. Same numbers as v13. Default pick |
| redo-v15 | dist/zchg-sinkhole-redo-v15.zip | 2a3bf86 | 2026-12-14 | redo-v14 plus the dashboard presets: HA / Mesh with the v14 specs, Standalone (no peer), and Tor. Use for the sinkhole's one-click modes |
| redo-v16 | dist/zchg-sinkhole-redo-v16.zip | d9be245 | 2026-12-14 | Zero is a state: `aether/total.h` (reduction by 0 gives the origin, inversion swaps 0 and infinity), the (0,0) origin on both rings, `origin_test`, `make ubsan`. Default pick; same numbers as v13 |
| redo-v17 | dist/zchg-sinkhole-hybrid.zip | 7ed841e | 2026-12-14 | The tri-emergent reference: `tri-emergent/` (AXIOMS.md, NOTES.md, split_test.py) read against the code, and the hybrid with its first live node B to VPS table. |
| redo-v18 | dist/zchg-sinkhole-axioms.zip | 4dc9b7d | 2026-12-14 | The axioms as law: `aether/axioms.c` (Z[i,phi], face, total reciprocation), `axioms_test` (A0 to A23), `make law`. |
| redo-v19 | dist/zchg-sinkhole-hybrid-pipe.zip | a2ff6a7 | 2026-12-14 | The hybrid over real UDP (`pipe_udp`): the origin frame (lock word 0x0000) and the infinite frame (0xFFFF); dense frames bounded to one packet (a stack overflow fixed). |
| redo-v20 | dist/zchg-sinkhole-zero-is-information.zip | d193b35 | 2026-12-14 | Zero is information: the zero-class run frame (a byte and a length, 74 B for 1 MiB of zeros), packet-sized infinite frames, 343-step dense frames, DNA address cache, sparse 4096-bit multiply (3x faster). |
| redo-v21 | dist/zchg-sinkhole-carrier.zip | b28f9cf | 2026-12-14 | The carrier (forum 1094): integer-pair carrier in `axioms.c` (zp_*), tests K1 to K6; A12 read as adjacency, not identity. |
| redo-v22 | dist/zchg-sinkhole-high-fidelity-zero.zip | 4c83b0d | 2026-12-14 | High-fidelity zero: balanced FIRE/WATER walks net to zero and carry 29 bits in 32 steps (tests Z1, Z2). |
| redo-v23 | dist/zchg-sinkhole-order-free.zip | f0ae634 | 2026-12-14 | Order does not matter: frame number and ring start step in each frame, any frame decodes alone, sliding window with selective resend. Live node B to VPS random 17 to 149 KiB/s. The default for the pipe. |
| redo-v24 | dist/zchg-sinkhole-redo-v24.zip | 742cafd | 2026-12-14 | Daemon `ZH_VERSION` 0.3.0 to 0.4.0, and only the HA / Mesh preset changed (redo-v23 specs, same settings, text says the order-free pipe is not yet in the daemon), a gcc 15 build fix, and the three-way of the three nodes on 0.4.0 benchmarked (tri-emergent/NOTES.md section 12). |
| redo-v25 | dist/zchg-sinkhole-genome-keeps-learning.zip | 8f9aeb6 | 2026-12-14 | The genome keeps learning between sessions and gets faster with use: saved with a checksum, the two ends compare fingerprints at the start (mismatch: both start empty), bounded table, memoised address walk. Live json-log 0.297x to 0.249x and 332 to 362 KiB/s over 3 sessions. |
| redo-v26 | dist/zchg-sinkhole-redo-v26.zip | 9e899e8 | 2026-12-14 | Comprehensive test and benchmark (RESULTS.md); five wrong or timing-fragile tests fixed; `tools/zh_test_all.sh`, `tools/dns_bench.py`; the sanitized public build (`tools/make_public.sh` + `tools/public_scan.sh`, refuses to zip anything private); README, release notes and dashboard links updated. |
| redo-v27 | dist/zchg-sinkhole-redo-v27.zip | a079037 | 2026-12-14 | The hybrid pipe made secure with the tree's own keyed mix only: shared secret `PIPE_KEY`, mutual hello, per-session key, 12-byte tag on every datagram, encrypted frame bodies, public ring seed. `auth_test`, `conf_test`, `attack_test`; the first 32 output bytes of `ae4_mix` found not to diffuse. Not a proof: no outside analysis. |
| redo-v28 | dist/zchg-sinkhole-redo-v28.zip | b95e5da | 2026-12-14 | The ring made fast with byte-identical output (proved by hash): read-out by exact addition, half-cost squaring, genome address as a sum of constants. First pass 3.4x, known traffic 4.5x faster; loopback keyed pipe 973 KiB/s on JSON log (was about 150). |
| redo-v29 | dist/zchg-sinkhole-redo-v29.zip | 1ce07df | 2026-12-14 | The hybrid pipe as a library (many peers, long-lived sessions, whole messages both ways, session renewal) and as an optional daemon transport for every cluster frame (`ZH_PIPE=1`, off by default; HTTP when no session); the tunnel's living libraries replaced by the genome. New tests: pipe_lib_test, test_pipe, test_pipe_dns, test_tunnel. |
| redo-v30 | dist/zchg-sinkhole-redo-v30.zip | 4ff66ca | 2026-12-15 | The exit through the mesh tunnel (`ZH_TUNNEL_TRANSPARENT`, `ZH_TUNNEL_EXIT`): a LAN's TCP connections leave from another node, only to addresses the sinkhole answered for. New test: test_exit (own network namespace). |
| redo-v31 | dist/zchg-sinkhole-redo-v31.zip | 632546d | 2026-12-15 | Peers admitted by a converged digest, not an address (`ZH_CONVERGE`, ported from HDGL-fabric): signed `LOCK` frames, three digests within Hamming 3 to lock, a locked peer admitted from any address, a polling peer remembered as one that cannot be dialled; `ZH_CONCEAL` cover frames at one size and a steady pace. Off by default; not deployed. test_exit runs it with `ZH_CONVERGE_TEST=1`. |
| redo-v32 | dist/zchg-sinkhole-redo-v32.zip | this zip | 2026-12-15 | Sealed links between nodes (`ZH_SEAL`, `ZH_SEAL_PORT`): every node-to-node connection is a keyed stream with no HTTP on the wire (hello, session key from the cluster secret, keystream from the tree's own mix); the daemon's HTTP and signed frames run inside unchanged. `test_exit` sniffs the wire and checks for readable HTTP. Live on node A and the VPS. Also `PRESETS.md`: every preset and switch, and what each is for. |

The zips for living-v0 and living-v1 were added later: living-v1 was first delivered as `zchg-sinkhole-living.zip`, and v0 had none. `dist/zchg-sinkhole-redo-v23-versions.zip` is redo-v23 with the versioning files of that day; `dist/zchg-hole-public.zip` is the sanitized public build of the latest release (see `tools/make_public.sh`).
