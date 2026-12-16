# ZCHG Sinkhole — release notes & verification status

For install instructions, feature overview, and configuration, see
[`README.md`](README.md). This file tracks what changed between releases and,
more importantly, exactly what has and hasn't been exercised — read it before
trusting this in front of a network you care about.

## What changed from 0.1 → 0.2

| Gap in 0.1 | 0.2 |
|---|---|
| Single-threaded / TCP blocking | Worker threads: TCP, DoT, DoH upstream I/O and list parsing never block DNS; TCP *clients* are async |
| DoT/DoH upstreams | `tls://ip#name`, `https://ip/dns-query#name`, certificates verified, connections reused |
| DNSSEC | Trusted validating-upstream model: AD bit kept only when it arrived over a verified TLS channel, stripped otherwise. Local validation landed later — see below |
| Regex blocking | POSIX ERE allow/deny entries (max 256), synced between nodes |
| Per-client groups | 8 groups; client IP/CIDR → group; per-group blocking on/off, gravity lists on/off, entry scoping |
| IPv6 | Dual-stack listeners, AAAA/PTR local records, v6 ACL/clients/upstreams (HTTP cluster port stays IPv4) |
| Restart-surviving history | Last 24 h replayed from `queries.log`; hourly long-term totals (400 days) in `longterm.txt` |
| DHCP | DHCPv4 server, pool, reservations, lease hostnames in DNS |
| Plain HTTP admin | HTTPS (auto self-signed cert, or your own); plain HTTP loopback-only by default |
| UI | Tabs: dashboard (24 h + 30 d), query log (filter, one-click allow/block), lists, groups/clients, adlists, local DNS, DHCP, system |

## What changed from 0.2 → this release

- **Local DNSSEC validation** against a built-in root trust anchor (`ZH_DNSSEC=1`, needs `ZH_ITERATIVE=1`); the anchor is overridable via `ZH_DNSSEC_TA`.
- **Iterative resolution** from root hints (`ZH_ITERATIVE=1`) as a fallback alongside forwarding upstreams.
- **mDNS peer discovery** (RFC 6762/6763 subset, `_zchg-hole._tcp.local`) — nodes find each other on the LAN without `ZH_PEERS`; discovery only triggers a one-shot dial, real trust is still gated by HMAC-verified gossip.
- **Cluster-aware DHCP**: the configured range is split deterministically across currently healthy cluster members, recomputed as membership changes. Only new-lease allocation is slice-restricted — existing leases and reservations are honored pool-wide regardless of which node issued them.
- **CH-0**: an authenticated carrier riding inside the already-HMAC-signed frame header, keyed independently from per-connection state. Internal to the cluster transport; nothing in the admin surface depends on it.
- **Phase 6 tunnel**: an authenticated TCP port-forward between cluster members (`ZH_TUNNEL*`), replacing the Tor dependency from earlier drafts of this project. HMAC-authenticated, not encrypted — treat it like an authenticated relay, not a VPN, if that distinction matters for your threat model.
- **HDGL-carried DNS forwarding** (`hdgl://peer-ip` as an upstream, `ZH_HDGL_UPSTREAM=1` to accept it): forward a query to a sibling cluster node as an authenticated frame instead of speaking DNS/DoT/DoH to it, so that leg of the path doesn't look like DNS traffic. Fixed a real bug in the shared client transport along the way: `zchg_transport_socket_connect()` never bound an explicit source address before connecting, so on a multi-homed host the kernel could pick a source IP that didn't match `LN_LOCAL_NODE` — the receiving peer's source-IP check then silently dropped the frame. This affected every frame type sent through the shared client path (gossip, sync, tunnel), not just this feature; it's fixed now for all of them.
- **`--selftest`**: runs real daemon startup plus a live HMAC + cluster round-trip, wired into the provided systemd unit as `ExecStartPre` so a broken config fails the service start instead of serving half-configured.
- Dashboard rewritten for clarity on both desktop and mobile; no functional change to the admin API.
- **Settings registry** (`zh_config.c`, new `GET`/`POST /api/config`, `POST /api/restart`): every environment variable the daemon reads is now a schema entry (category, kind, default, help text, whether it's a secret, whether it needs a restart) backing a full dashboard settings editor — no more hand-editing the env file for anything. Changes persist to `ZH_ENV_FILE` (default `/etc/zchg-hole.env`, which the daemon now reads itself at startup via `zh_config_load_env_file()`, so this works even without systemd's own `EnvironmentFile=`) and, for the subset the registry marks safe (upstreams, ACLs, blocking mode, rate limit, privacy, cache TTLs, gravity/sync intervals, HDGL-forward accept, admin token/plain-HTTP policy, and more), apply to the running daemon immediately; everything else is flagged restart-required, with a one-click `systemctl restart zchg-hole` from the dashboard. The upstream list and HDGL-carried DNS forwarding (above) get dedicated builder UI — picking a protocol and address, or a configured peer — instead of hand-typed `hdgl://`/`tls://`/`https://` spec strings.
- **DHCP cluster failover (full lease-state replication)**: every lease mutation — dynamic ACK, RELEASE, static reservation set/delete — now routes through one merge function (`zh_dhcp_lease_merge()`) that mirrors the custom-list replication pattern exactly: last-writer-wins by mtime, releases are tombstones so they propagate instead of silently reappearing from a peer's older copy. Lease state rides the *same* HMAC-signed anti-entropy channel the custom lists already use (`zh_sync.c`, new `"L"` wire lines) — not a new protocol. This is what turns the pool-range split above into real failover: a node picking up a dead peer's folded slice already has every lease that peer had handed out, because it had been receiving these merges all along.
- **DHCPv6**: a second, independent server (`zh_dhcp6.c`) mirroring DHCPv4 1:1 — stateful IA_NA address leases (SOLICIT/ADVERTISE/REQUEST/REPLY/RENEW/REBIND/RELEASE/DECLINE/CONFIRM/INFORMATION-REQUEST), the same cluster pool-split/failover model, static reservations (keyed by client DUID + IAID — v6 has no MAC), and full lease-state replication over the same `"6"` wire lines. Prefix Delegation (IA_PD) is out of scope. `ZH_DHCP6=1 ZH_DHCP6_RANGE=fd00::100,fd00::200 ZH_DHCP6_IFACE=eth0` (the interface is required — needed to join the `ff02::1:2` multicast group real clients send to).
- **Fundamentals consolidation**: audited the whole tree against two reference snapshots (the pre-session feature baseline, and the bare ZCHG transport/lattice layer with no sinkhole application code) to confirm nothing had regressed and the core transport/lattice files were still untouched. Found and fixed one real instance of a hand-rolled mechanism duplicating a shared one: `zh_sync.c`'s peer-post client was reimplementing `zchg_client_send_frame()` (the same pooled client gossip/tunnel/mDNS/HDGL-forward already use) in miniature. Consolidating it surfaced two latent bugs in the shared client itself — it never returned the real HTTP status (a 403 looked identical to success) and it always connected on *this* node's own port rather than the configured peer's port (harmless when every node shares one port by convention, genuinely wrong when `ZH_PEER_PORT` differs, which `tests/test_sync.py`'s two-node setup exercises) — both are fixed now for every caller. DHCP's own cluster pool-split logic was deliberately *not* rerouted through `zchg_lattice_get_strand_authority()`: that selector is a max-authority-weight, winner-take-all pick (every strand currently carries the same per-node authority weight), not a true 8-way partition, so using it here would have collapsed the N-way pool split down to a single node serving the whole range. Instead, that same split algorithm (unchanged in behavior) was extracted into `zh_cluster.c`, shared verbatim by both DHCPv4 and DHCPv6.

## Tests

`make test-hole` (needs `python3-dnspython`, `openssl`). All suites pass, including under ASan/UBSan, plus 30k fuzzed packets.

## Verified vs. not verified

**Verified in this environment:** DNS answering (UDP, cache, forwarding, gravity/wildcard/regex blocking), the full build with zero compiler warnings, `--selftest` (including the CH-0/HMAC round-trip), a two-member DHCP cluster split producing the expected address ranges, clean startup/shutdown with `ZH_ITERATIVE=1 ZH_DNSSEC=1`, a live two-process HDGL DNS-forward round trip (two real daemon instances on distinct addresses, one with no real upstream at all, resolving purely through the other over the authenticated cluster frame carrier), and — new this release — a live two-node DHCPv4 DISCOVER/REQUEST/ACK exchange with the resulting lease, a RELEASE (tombstone), and a static reservation all replicating to the second node over the real sync channel (`tests/test_dhcp_repl.py`), which is what caught a genuine wire-format bug (an empty trailing field silently dropped by `strtok_r`, affecting any lease with no hostname) before it shipped.

**Not run here:**
- The Proxmox script (`pct`) and the systemd unit, outside a sandboxed check of the unit file itself.
- IPv6 on a live socket — this sandbox's kernel has IPv6 disabled entirely (`socket(AF_INET6, ...)` itself is refused, not merely unconfigured), so **DHCPv6 could not be exercised end-to-end here at all**: `tests/test_dhcp6.py` detects this and skips with a clear reason rather than reporting a false pass or fail. The DHCPv6 code was verified by build (zero warnings), structural mirroring against the already-tested DHCPv4 implementation, and manual review of the packet parse/build paths; it has not seen a live SOLICIT/ADVERTISE/REQUEST/REPLY exchange. Treat it as reviewed-but-unexercised until run on a host with a working IPv6 stack.
- DoH (code written and reviewed; only DoT has been exercised against a live upstream).
- DHCP against real broadcast clients (tested via unicast directly to the server).
- The Phase 6 tunnel and mDNS discovery against two independent physical hosts on a real LAN (tested via loopback/synthetic peers in-process).

**Not built at all:**
- DHCPv6 Prefix Delegation (IA_PD) — stateful IA_NA address leases only, by design (see above).
- Per-group adlists (gravity enforcement is on/off per group, but all groups share the same subscribed lists).
- Group sync between cluster nodes — group definitions still don't replicate (DHCP reservations now do, see above). Custom allow/deny lists replicate explicitly (last-writer-wins, same mechanism DHCP leases now use).
- Editing upstreams or DHCP/DHCPv6 settings from the dashboard — those stay in the environment file (the settings registry's safe-apply subset doesn't include them; see "Settings registry" above).

A second DHCP(v4 or v6) server on the same network will conflict with this one outside of this project's own cluster-split mechanism; don't point two unrelated DHCP servers at the same pool.
