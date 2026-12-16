# Presets and switches, every version

Updated 2026-12-16 (v0.05, redo-v41; first written at redo-v34). The table of A now lives in one C file, `src/zh_presets.c`; the dashboard reads it from `/api/presets` and draws it as a Venn colour wheel (circles: resolves itself, mesh, encrypted or hidden; ringed dot = third party). `zchg_daemon --presets-test` loops through every preset and every ordered pair. Three kinds of ingredient: **A** the dashboard's one-click presets, **B** the wire and codec options each version added, **C** the daemon's switches. "Third party" means a resolver or library outside zchg.org, josefkulovany.com and the stealthmachines repos. `VERSIONS.md` has the full version list; `web/dashboard.html` (`const presets`) is the authority for A.

## A. Dashboard presets (System tab, "Mode presets")

A DNS preset first returns the resolver and mode settings it manages to the Restore-defaults baseline, then applies its own, so two DNS presets never mix. The transport presets (section A2 below) set only their own keys and stack. There are 16 presets in all.

| Preset | Settings | Since | Third party | Use |
|---|---|---|---|---|
| Recursive (root hints) | `ZH_ITERATIVE=1`, `ZH_DNSSEC=0` | living-v0 | none (public root servers only) | **Default for your own nodes.** The VPS runs this. Queries leave in plain DNS. |
| Recursive + DNSSEC (hardened) | `ZH_ITERATIVE=1`, `ZH_DNSSEC=1` | living-v0 | OpenSSL for signatures | Public-facing nodes. |
| Forwarding (DoH) | Cloudflare + Google DoH, iterative off | living-v0 | **yes** + OpenSSL | Legacy/outward payload; passes Cloudflare's Secure DNS check. |
| Forwarding (DoT) | Cloudflare + Google DoT, iterative off | living-v0 | **yes** + OpenSSL | Legacy; port 853 is easy to block. |
| HA / Mesh (cluster redundancy) | `ZH_HDGL_UPSTREAM=1`, `ZH_SYNC_INTERVAL=30`; from redo-v15 also iterative on, DNSSEC off, cache floor 300 s | living-v0, values grown at redo-v15, text at redo-v24 | none | **The mesh preset.** Needs `ZH_PEERS`. Does not yet turn on pipe, seal or converge. |
| Standalone (redo-v14, no peer) | iterative on, DNSSEC off, hdgl off, cache 300 s to 24 h | redo-v15 | none | One node, no peers. |
| Tor (fast cache-first, private) | DoT to Cloudflare, Quad9, Google; cache 300 s to 24 h; `ZH_PRIVACY=2`; `ZH_ONION=1`, `ZH_ONION_HOPS=2` | redo-v15, onion engine redo-v33, circuits redo-v40 | **yes** x3 (the DoT part) | Runs this node as an onion relay and sends its DoT lookups through a circuit of two mesh peers (`ZH_ONION_HOPS=2`, last hop the exit), so the resolver sees the exit, not you. Needs two peers that run the relay; fails closed if no circuit can be built. Only the node's own lookups, not your browsing; not the Tor network. |
| Restore defaults | everything back to out-of-the-box (forwarding to 1.1.1.1/9.9.9.9, DNSSEC off, mesh off) | living-v0, baseline widened at redo-v15 | baseline forwards to Cloudflare and Quad9 | The light undo button: resolver and mode settings only. |
| Restore to a basic sinkhole | Restore defaults, and also pipe, seal, converge and the onion off, `ZH_PEERS` and `ZH_PIPE_PEERS` empty, the tunnel off with its listener, peer, destination, transparent and exit roles cleared | v0.05 (redo-v41) | baseline forwards to Cloudflare and Quad9 | The full reset: takes a node out of its cluster. Counts as Experimental on a node with peers. If the node is a LAN's tunnel gateway, remove the firewall redirect to `ZH_TUNNEL_LISTEN` first; the daemon does not own it and a redirect with nothing listening stops that LAN's TCP. |

History: living-v0 to redo-v14 had six (the two Recursive ones, the two Forwarding ones, HA / Mesh, Restore defaults); redo-v15 added Standalone and Tor and widened HA/Mesh; redo-v24 changed only HA/Mesh's text. The transport presets (A2) came at redo-v36, Tor got its circuits at redo-v40, and Restore to a basic sinkhole came at redo-v41 (v0.05). No preset exists yet for the exit.

## B. Wire and codec options, by version

Wire cost = bytes on the wire per data byte, lower is better, all measured in this project (details and conditions in `VERSIONS.md`). "new" = data never seen; "repeat" = data the other end has seen.

| Option | Version | Cost | Verdict |
|---|---|---|---|
| Tafel digital codec | redo-v1 (= living-v4) | 1.06x new | Best on new data. The tunnel's codec. **Use.** |
| Keyed-mix auth, no OpenSSL HMAC | redo-v2 | same | **Use.** |
| Mated-lattice wave line | living-v1 to v22 (v21: 1.47x live) | 1.47x | Old line, kept for history. v22 added private browsing through it. |
| Atom stealth carrier | redo-v3 | 6,554x+ | Research only, superseded. |
| Wave stealth carrier | redo-v4 | 1,170x+ | Hides that traffic exists (about 1 bit a frame). Hiding, not speed. |
| Aether wave link / spiral8 | redo-v5 to v7 (v7: 2.00x) | 2.0 to 2.5x | Reference; v7 best of that line. |
| Slot library | redo-v8 | 0.269x repeat | Needs a library kept at both ends. |
| Coupled strands + successor links | redo-v9 | 0.111x repeat | Cheapest on repeats; library required. |
| Counterless z8 tunnel | redo-v10 | about 4.2x new | No counter, header, tag, ack. Costly. |
| z8 + DNA | redo-v11 | 0.280x repeat, 4.74x new | Repeats with no library. |
| **The hybrid** (dense steps + DNA) | redo-v12, v13 on 4096-bit | 2.40x new, 0.145x repeat | **Default when no library may be kept.** |
| First-party proof | redo-v14 | same | libc/libm only (`make nothirdparty`). |
| Zero is a state | redo-v16, v18 to v22 | n/a | Origin and infinite frames, zero-run frame (74 B per MiB of zeros), carrier, high-fidelity zero. |
| Hybrid over UDP | redo-v19, v20 | 1.08x random live | The pipe on a real link. |
| **Order-free pipe** | redo-v23 | 1.03x random, 0.13x repeat; 149 / 80 KiB/s live | **The pipe's default.** |
| Persistent genome | redo-v25 | 0.249x json-log | Faster with use. |
| Authenticated, encrypted pipe | redo-v27 | same | Keyed mix only; not outside-analysed. |
| Fast ring | redo-v28 | byte-identical | 973 KiB/s loopback on JSON log. |
| Pipe as library and daemon transport | redo-v29 | n/a | `ZH_PIPE=1`; many peers, renewable sessions. |
| Sealed node links | redo-v32 | n/a | No HTTP on the wire between nodes. **Live.** |
| Onion circuits | redo-v33 | n/a | Up to six hops, layered keyed mix, relay in the daemon. Live since redo-v40: carries the Tor preset's resolver connections (`ZH_ONION_HOPS`), relay keys derived from the cluster secret. No forward secrecy, no end-to-end integrity inside the stream. |

## C. Daemon switches (dashboard categories)

Introduced at living-v0 unless noted. Settings the dashboard does not show are read from the environment only.

| Category | Switches | Use |
|---|---|---|
| Upstreams | `ZH_UPSTREAMS`, `ZH_ITERATIVE`, `ZH_DNSSEC`, `ZH_DNSSEC_TA`, `ZH_HDGL_UPSTREAM` | Where answers come from. `ZH_UPSTREAMS=none` gives zero upstreams (empty means the default 1.1.1.1,9.9.9.9). |
| Cluster | `LN_CLUSTER_SECRET`, `LN_*`, `ZH_PEERS`, `ZH_PEER_PORT`, `ZH_SYNC_INTERVAL` | Membership and sync. The secret roots every key. |
| Tunnel | `ZH_TUNNEL`, `_PEER`, `_LISTEN`, `_DEST`; v30 `ZH_TUNNEL_TRANSPARENT` (home), `ZH_TUNNEL_EXIT` (exit); v31 `ZH_CONVERGE`, `ZH_CONCEAL`; v32 `ZH_SEAL`, `ZH_SEAL_PORT`; v33 `ZH_ONION`, `ZH_ONION_PORT`, `ZH_ONION_KEY` | The mesh, the exit, hidden peers, sealed links. |
| Pipe (v29) | `ZH_PIPE`, `_PORT`, `_BIND`, `_DIR`, `_PEERS` | Encrypted UDP pipe between nodes. |
| DHCP | `ZH_DHCP`, `_RANGE`, `_ROUTER`, `_DNS`, `_DOMAIN`, `_LEASE_H`, `_IFACE`, `_NETMASK`, `_PORT`, `_CLIENT_PORT`, and the `ZH_DHCP6*` set | Replace the router's DHCP. |
| Blocking | `ZH_BLOCK_MODE`, `_IP`, `_IP6`, `ZH_GRAVITY_INTERVAL_H`, `_SCRIPT` | The sinkhole itself. |
| Network | `ZH_DNS_PORT`, `_BIND`, `_BIND6`, `ZH_ALLOW_NETS`, `ZH_OPEN`, `ZH_RATE_LIMIT`, `ZH_PRIVACY`, `ZH_QUERY_LOG`, `ZH_DOMAIN`, `ZH_HOSTNAME` | Who may ask; keep off open-resolver. |
| Cache | `ZH_CACHE_SIZE`, `_MIN_TTL`, `_MAX_TTL` | Speed. |
| Admin | `ZH_ADMIN_TOKEN`, `_TLS_PORT`, `_PLAIN`, `ZH_TLS_CERT`, `_KEY`, `_CA_FILE` | Dashboard; TLS uses OpenSSL, plain does not. |
| System | `ZH_WORKERS`, `ZH_RUN_USER`, `ZH_DATA_DIR` | Service running. |
| Env only | `ZH_TUNNEL_NAT_PEERS`, `ZH_TUNNEL_PULL`, `ZH_TUNNEL_DEBUG`, `ZH_CONCEAL_MS`, `ZH_CONCEAL_BYTES`, `ZH_CONVERGE_TEST`, `ZH_SEAL_TEST` | NAT'd peers, polling, debug, test modes. |

## Transport presets and the pipe codec (redo-v36)

The pipe now has a codec selector, `ZH_PIPE_CODEC` (live, no restart; each end may use a different one, because every frame says which codec made it). Each is a preset in the dashboard's C table. They belong to a second group of settings, the transport group (`ZH_PIPE`, `ZH_PIPE_CODEC`, `ZH_SEAL`, `ZH_SEAL_PORT`, `ZH_CONVERGE`, `ZH_CONCEAL`): a transport preset resets and sets only that group and never undoes the DNS mode, and the DNS presets (the four originals, Mesh, Standalone, Tor, Restore) never touch the transport group, so applying Recursive on a node with the pipe or seal on leaves them on. Switching `ZH_PIPE`, `ZH_SEAL` or `ZH_CONVERGE` on needs a restart; the codec is live.

| Preset | Sets | Measured (loopback, mixed traffic) | Notes |
|---|---|---|---|
| Pipe: hybrid | `ZH_PIPE=1`, codec hybrid | 0.93x clean, 1.04x with 5% loss | Genome and dense steps; fewest bytes. |
| Pipe: plain | codec plain | 1.3x clean | Encrypted bytes, no coding. |
| Pipe: Spiral8 | codec spiral8 | 2.3x | Bytes as 9-bit symbols of dense Spiral8 frames (redo-v7); digital on the wire. |
| Pipe: aether wave | codec wave | 3.0x | The aether wave link (redo-v5 line): 434 bytes a frame; each frame is read back at the sender and goes the hybrid way instead if it would not decode exactly. Digital on the wire. |
| Sealed node links | `ZH_SEAL=1`, `ZH_SEAL_PORT=9902` | | redo-v32. |
| Converge + cover | `ZH_CONVERGE=1`, `ZH_CONCEAL=1` | | redo-v31. |
| Transport off | all of the above off, codec hybrid | | The undo for the transport presets. |

All four codecs pass the pipe library test on a clean link and with 5% loss, 5% reordering and 5% duplication, and ends with different codecs talk. Foresight rules added: `pipe-no-peers`, `codec-no-pipe`, `codec-unknown` (duds), `seal-alone` (warning), and cost notes for each codec.

## Blends anywhere on the Venn, saved blends, and the gamut (redo-v36)

You can save any number of blends from the blend panel (kept in your browser); each is a diamond on the Venn at the circles its settings fall in, and clicking it loads it. "Every blend, judged" asks the daemon (`GET /api/presets/gamut`, `zchg_daemon --presets-gamut`) to judge every stack of up to three presets in every order, with settings that end up identical counted once: 299 distinct blends on a node with a peer, 49 with no problems foreseen, 181 with caveats, 69 duds. Pick a part of the Venn, or drop the blend dot there, to list the usable blends that live exactly in it, ranked by the goals you chose.

## The goal "Highly available" (redo-v36)

Added as its own goal because "Mesh and redundancy" is about sharing work and state; this one is about still answering when a node or link fails (siblings to fall back on, sessions that renew and resend, a node that resolves for itself, peers admitted without a fixed address). Scored from what the code does, not an uptime guarantee. Best: HA / Mesh (3) and Converge + cover (3).

## Gaps

Still not presets, and why: the mated-lattice wave pipe (living-v21), the wave and atom stealth carriers (redo-v4, v3), the Tafel codec (redo-v1), slot libraries (v8/v9) and the exit tunnel are not settings of the daemon (they are libraries, test tools, or need addresses), so a preset could not apply them; they stay in the wire-options table. The wave stealth carrier is a hiding channel at about 1 bit a frame and is not wired into the daemon. Presets are not renamed here; "Mesh (sealed)", renaming "Tor", and a baseline that forwards to nobody all need your word.

## Foreseeing dud configurations (redo-v34)

In the dashboard you can drag a preset onto the blend dot to combine presets, drag the blend dot into a circle to add what that circle means (resolves itself = recursion on, mesh = mesh forwarding and 30 s sync, encrypted / hidden = the onion relay), and edit any value. Before you apply, the daemon judges the result (`POST /api/presets/check`, rules in `src/zh_presets.c`): a dud will not do what it says or will not start, a warning works but not as its label promises.

| Finding | Level | Why |
|---|---|---|
| `dnssec-no-recursion` | dud | Only root-hints resolution validates; a forwarding node's answers are not validated. |
| `mesh-no-peers` | dud | Mesh forwarding needs `ZH_PEERS`. |
| `onion-no-key` | dud | The relay does not start without a 64-hex `ZH_ONION_KEY`. |
| `tunnel-both-roles`, `transparent-no-peer`, `seal-no-port` | dud | Contradictory or incomplete tunnel and seal settings. |
| `no-resolver` | dud | Recursion explicitly off, no upstream and no mesh forwarding: nothing can answer an outside name. (An empty list or `none` leaves recursion on unless `ZH_ITERATIVE=0`; the daemon skips a token it cannot parse.) |
| `recursion-falls-back` | warning | **Recursive (root hints) falls back to the configured forwarders when root resolution fails, and the default list is 1.1.1.1 and 9.9.9.9.** Clear the upstream list for no fallback (DNSSEC mode never falls back). |
| `third-party-upstream`, `cache-min-above-max`, `sync-too-fast`, `converge-alone`, `exit-no-tunnel`, `open-resolver` | warning | Works, but not as intended. |

`zchg_daemon --presets-space` prints a verdict for all 64 combinations of recursion, DNSSEC, mesh, onion and upstream kind (default, DoH, DoT, mesh): 13 ok, 13 with notes only, 20 warnings, 18 duds on a node that has peers and an onion key. The checks cannot see what they do not model (for example whether a peer is reachable), so "no problems foreseen" is not a guarantee.

### Shape the web (redo-v35)

The spider web in the dashboard is also a control. Drag each goal's point out to how much you want it (0 to 3) and the daemon (`POST /api/presets/suggest`, solver in `src/zh_presets.c`) tries every stack of up to three presets, in order, and offers the closest. A part only counts toward a goal while every setting it sets survives the later parts: a preset overridden by a later one has lost what it offered. Each candidate is judged by the dud check above (a dud is ranked far below anything else, each warning costs a little, extra parts that add nothing are dropped). "Load into blend" puts the stack in the blend panel, where you can still edit it before applying. The goal scores are this project's own judgement, so a suggestion is only as good as those scores.

## Blends that cannot be duds, and the palette (redo-v37)
Every dud rule of the foresight check now has a smallest fix, written in C beside the rules (`repair_state` in `src/zh_presets.c`):
DNSSEC or "no resolver" gets Recursive switched on; mesh forwarding without peers is dropped; the onion relay without a key is dropped; an unknown codec becomes hybrid; a codec without the pipe switches the pipe on (or, with no peers, falls back to hybrid); a pipe with no peers is switched off; sealing without a port gets 9902; a cache minimum above the maximum is lowered to it; a sync interval under 5 seconds becomes 5.
Only a dud, or a number that makes no sense, is changed. A blend that is not a dud comes through untouched, so every preset, the four original ones included, is exactly as it was (batch check 12 proves it). Warnings are left for you to read.
This makes the space of usable blends open-ended. Any stack of presets in any order can be mended into a usable blend (all 299 gamut blends, on a node with peers and a key, and on one without). The sync interval, cache maximum and cache minimum are free numbers: any value in range cannot make a dud, so between any two blends there are more. The dashboard's sliders move them inside those ranges.
In the dashboard the default is safe: the blend you build is mended as you build it, what changed is listed ("adjusted ZH_ITERATIVE: 0 to 1 - why"), "New palette" shows 12 invented blends, "Invent from my web" makes one tuned toward the spider web you drew, "Shape the web" and "Judge all blends" offer only usable blends. The **Experimental mode** checkbox turns the mending off and shows the duds, marked, so they can be explored or applied on purpose.
Endpoints: `POST /api/presets/repair` (a proposal in, the mended state, the fixes and the verdict out), `POST /api/presets/invent` (`seed`, optional `t` profile), `GET /api/presets/gamut?safe=1`, `POST /api/presets/suggest` with `exp=1` for no mending. Command line: `--presets-invent <seed>`.
Honest limits: the mending only knows the managed settings and what the daemon can see (peers, an onion key). A blend can be usable and still have warnings; and what a node has to be to carry a preset (peers, a key) is a fact about the node, so on a node without them the mending drops the part instead of making it work.
