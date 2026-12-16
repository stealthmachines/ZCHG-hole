# Presets and switches, every version

Updated 2026-12-15 (redo-v34). The table of A now lives in one C file, `src/zh_presets.c`; the dashboard reads it from `/api/presets` and draws it as a Venn colour wheel (circles: resolves itself, mesh, encrypted or hidden; ringed dot = third party). `zchg_daemon --presets-test` loops through every preset and every ordered pair. Three kinds of ingredient: **A** the dashboard's one-click presets, **B** the wire and codec options each version added, **C** the daemon's switches. "Third party" means a resolver or library outside zchg.org, josefkulovany.com and the stealthmachines repos. `VERSIONS.md` has the full version list; `web/dashboard.html` (`const presets`) is the authority for A.

## A. Dashboard presets (System tab, "Mode presets")

Each preset first returns the preset-managed settings to the Restore-defaults baseline, then applies its own, so presets never mix.

| Preset | Settings | Since | Third party | Use |
|---|---|---|---|---|
| Recursive (root hints) | `ZH_ITERATIVE=1`, `ZH_DNSSEC=0` | living-v0 | none (public root servers only) | **Default for your own nodes.** The VPS runs this. Queries leave in plain DNS. |
| Recursive + DNSSEC (hardened) | `ZH_ITERATIVE=1`, `ZH_DNSSEC=1` | living-v0 | OpenSSL for signatures | Public-facing nodes. |
| Forwarding (DoH) | Cloudflare + Google DoH, iterative off | living-v0 | **yes** + OpenSSL | Legacy/outward payload; passes Cloudflare's Secure DNS check. |
| Forwarding (DoT) | Cloudflare + Google DoT, iterative off | living-v0 | **yes** + OpenSSL | Legacy; port 853 is easy to block. |
| HA / Mesh (cluster redundancy) | `ZH_HDGL_UPSTREAM=1`, `ZH_SYNC_INTERVAL=30`; from redo-v15 also iterative on, DNSSEC off, cache floor 300 s | living-v0, values grown at redo-v15, text at redo-v24 | none | **The mesh preset.** Needs `ZH_PEERS`. Does not yet turn on pipe, seal or converge. |
| Standalone (redo-v14, no peer) | iterative on, DNSSEC off, hdgl off, cache 300 s to 24 h | redo-v15 | none | One node, no peers. |
| Tor (fast cache-first, private) | DoT to Cloudflare, Quad9, Google; cache 300 s to 24 h; `ZH_PRIVACY=2`; from redo-v33 `ZH_ONION=1` | redo-v15, onion engine redo-v33 | **yes** x3 (the DoT part) | Runs this node as an onion relay for your own mesh. The DNS still leaves over DoT; this is not the Tor network. |
| Restore defaults | everything back to out-of-the-box (forwarding to 1.1.1.1/9.9.9.9, DNSSEC off, mesh off) | living-v0, baseline widened at redo-v15 | baseline forwards to Cloudflare and Quad9 | The undo button. |

History: living-v0 to redo-v14 had six (the two Recursive ones, the two Forwarding ones, HA / Mesh, Restore defaults); redo-v15 added Standalone and Tor and widened HA/Mesh; redo-v24 changed only HA/Mesh's text. No preset exists yet for the pipe, the exit, converge or seal.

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
| Onion circuits | redo-v33 | n/a | Up to six hops, layered keyed mix, relay in the daemon. Tested on loopback; not deployed. No forward secrecy, no end-to-end integrity inside the stream. |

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

## Gaps

No preset for the pipe, exit, converge or seal. Presets are not changed here; adding "Mesh (sealed)", renaming "Tor", and a baseline that forwards to nobody all need your word.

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
