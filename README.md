# ZCHG Sinkhole — a proprietary sinkhole built on ZCHG v0.6 
(ZCHG v0.6 = https://github.com/ZCHGorg/NGINX-HDGL)

A DNS sinkhole / ad-blocking resolver written in pure C that runs **inside** the
ZCHG v0.6 daemon (same select loop, same HTTP front door, same HMAC frames).
One binary, ~11 MB RSS with an 80k-domain list loaded, no PHP, no SQLite, no dnsmasq.

[Last year, I developed a couple of stacks of privacy tools which were powerful](https://forum.zchg.org/t/lxc-secure-dns-stack-for-cloudflare-using-unbound-pihole-tor-repressed-avahi/626), and popular, [and maybe even relatively private](https://forum.zchg.org/t/lxc-tor-pihole-unbound-dnssec-anonymous-recursive-secure-dns/621), but also - it was a stack.  Rather too complicated.  

So, I did what anyone would do, I consolidated all of those stack's purposes (**Unbound, Avahi, Pihole, Tor, DHCP, DoH, DoT, DNSSEC, IPV6, NGINX, Tor being also our very own Analog-over-Digital HDGL, etc.) in one solution**, I flavored it all in C to make sure it was also lightning fast, and then I made it so you can monitor & modify it all from a simple browser-based dashboard.  Voila!  Enjoy.

# 1) Place both the .zip and the .sh enclosed in this zip into your working directory.  [You can use Filezilla](https://filezilla-project.org/), which is nice for transferring files to Proxmox with ease.


# 2) Run this command:
```
IP=192.168.0.77/24 ./proxmox-create-lxc.sh zchg-sinkhole.zip
```

# 3) If successful, your installer will provide you with the rest of the instructions, which should look like this:
<img width="1023" height="323" alt="image" src="https://github.com/user-attachments/assets/3d700cfa-a6e6-4274-9c9f-6bdeb0f287e3" />


```
ZCHG Sinkhole installed.
   Dashboard : https://192.168.0.77:8443/admin   (self-signed certificate)
   Token     : <COPY AND PASTE THIS INTO BROWSER>
   Cert SHA-256: A REALLY LONG SHA-256 FINGERPRINT
   DNS       : 192.168.0.77:53   -> point your router's DHCP DNS (or clients) here
   Config    : /etc/zchg-hole.env    Logs: journalctl -u zchg-hole

Container 100 ready at 192.168.0.77.
Next: set your router's DHCP DNS (or client DNS) to 192.168.0.77.
Token:  pct exec 100 -- cat /var/lib/zchg-hole/admin.token
```

# 4) From here, your Dashboard should be ready in e.g. Mozilla Firefox or Internet Explorer, which of this writing looks like this:
<img width="1823" height="1024" alt="image" src="https://github.com/user-attachments/assets/6e2c44cd-c50c-4643-8d1e-2c068dd1ab6d" />
<img width="1915" height="979" alt="image" src="https://github.com/user-attachments/assets/2ceaec01-749a-46a2-bbcd-9c4cab758a4d" />


# ZCHG Sinkhole v0.3

[zchg.org](https://zchg.org) · [Project forum thread](https://zchg.org/t/1271) · [GitHub](https://github.com/stealthmachines/ZCHG-hole/) · [Release notes](README-HOLE.md)

A DNS sinkhole, DHCP server, and cluster, built as one dependency-free C binary.

It replaces a Pi-hole + Unbound + Tor + Avahi stack — usually four containers and
four config surfaces — with a single daemon, a single environment file, and a
dashboard served from the binary itself. Two or more instances find each other
over the LAN, replicate their custom block/allow lists, and split a shared
DHCP range between themselves — without a shared database.

```
dig @your-host example.com          # recursive / forwarding DNS, cached, filtered
curl -k https://your-host:8443/admin  # admin dashboard
```

---

## Why one binary

Pi-hole's architecture is a stack because each concern — resolving, blocking,
serving an admin UI, leasing addresses, talking to a second node — historically
came from a different project glued together with cron and shared volumes.
None of that is DNS-specific; it's integration cost. ZCHG Sinkhole folds all
five concerns into one event loop and one address space:

| Concern | Typical stack | ZCHG Sinkhole |
|---|---|---|
| Recursive/forwarding resolver | Unbound | built in (iterative + forwarding, DoT/DoH upstreams) |
| Blocking engine | Pi-hole (PHP + sqlite) | built in (gravity, wildcard, regex, per-group) |
| Admin UI | Pi-hole web (lighttpd + PHP) | built in (embedded dashboard, HTTPS) |
| Address leasing | isc-dhcp-server | built in (DHCPv4 + DHCPv6, cluster-aware, replicated lease state) |
| Peer discovery | Avahi | built in (mDNS subset, RFC 6762/6763) |
| Multi-node sync | gravity-sync (cron + rsync) | built in (signed gossip, converges in seconds) |

One process, one config file, one port range to firewall.

---

## Quick start

```bash
make build
cp deploy/zchg-hole.env.example /etc/zchg-hole.env
# edit /etc/zchg-hole.env — at minimum set LN_LOCAL_NODE and LN_CLUSTER_SECRET
sudo ./bin/zchg_daemon
```

Then point a client's DNS at this host and open `https://<host>:8443/admin` — the
admin token is printed on first start and saved to
`$ZH_DATA_DIR/admin.token`.

### Proxmox (LXC)

With `zchg-sinkhole.zip` on the Proxmox host:

```bash
IP=192.168.1.2/24 GW=192.168.1.1 ./deploy/proxmox-create-lxc.sh zchg-sinkhole.zip
```

This provisions a Debian 12 container (1 core, 256 MB, 2 GB disk), installs
the daemon, and prints the dashboard URL and admin token. Add
`DHCP_RANGE=192.168.1.100,192.168.1.200` to also hand out leases (turn the
router's own DHCP off first).

### Any existing Debian/Ubuntu host or container

```bash
unzip zchg-sinkhole.zip && sh deploy/install.sh
```

Either way, finish by pointing your router's DHCP (or each client) at this
host for DNS.

### Two or more nodes

Give every node the same `LN_CLUSTER_SECRET` and start them. mDNS finds peers
on the LAN automatically (`ZH_PEERS` is only needed if discovery is blocked by
switch configuration); from there, lists and DHCP leases converge by
themselves — see [Clustering](#clustering) below.

---

## What's inside

**DNS** — UDP + TCP, IPv4 and IPv6, recursive (root-hints iterative resolution)
or forwarding to upstreams over plain UDP, DoT, or DoH, with per-query EMA
latency tracking so the fastest upstream is preferred automatically. Optional
DNSSEC validation against a built-in root trust anchor. Responses are cached
and the last 24 hours of query history survive a restart.

**Blocking** — gravity (subscribed adlists), wildcard and POSIX-ERE regex
entries, exact allow/deny overrides, scoped to up to 8 client groups by
IP/CIDR (longest-prefix match). Each group independently toggles blocking and
gravity-list enforcement.

**DHCP** — DHCPv4 and DHCPv6 servers (the latter mirrors the former 1:1: stateful
IA_NA leases, static reservations keyed by client DUID + IAID, no Prefix
Delegation) with static reservations and lease-derived local DNS hostnames
(A/AAAA + PTR). On a multi-node cluster, each pool is split deterministically
across healthy members (sorted by address, recomputed as membership changes)
so two nodes never hand out the same lease without coordination — and lease
*state itself* replicates cluster-wide over the same signed channel custom
lists use, so a node picking up a dead peer's folded slice already knows every
lease that peer had handed out. That's full DHCP cluster failover, not just a
static range split.

**Clustering** — nodes discover each other over mDNS
(`_zchg-hole._tcp.local`, UDP 5353) and dial in to exchange a single signed
`GOSSIP` frame; every frame on the wire is HMAC-SHA256 authenticated with the
shared cluster secret, so discovery alone never grants trust. Custom
allow/deny entries and DHCPv4/DHCPv6 lease state (including static
reservations) all replicate explicitly, last-writer-wins, over the same
signed anti-entropy channel; each pool's address-range split is recomputed
independently per node from gossiped cluster membership, not replicated as
state. Group definitions don't replicate between nodes yet.

**Admin dashboard** — a single embedded page (no external assets, no build
step at request time) covering live stats, 24-hour and 30-day history charts,
a filterable query log with one-click allow/block, list and group management,
local DNS records, DHCP leases and reservations, and cluster/cache status.
Served over HTTPS (self-signed by default, or bring your own certificate);
plain HTTP is loopback-only unless explicitly opened up. Its System tab is a
full settings editor — every variable in `zchg-hole.env` is there, grouped and
documented, with a save per field that applies immediately where that's safe
and flags "restart required" where it isn't (plus a button to trigger that
restart). Upstream resolvers get a dedicated builder instead of hand-typed
spec strings, and HDGL-carried DNS forwarding (below) gets its own section:
toggle accepting inbound forwards, or pick a cluster peer and add it as an
upstream, with no `hdgl://` syntax to remember.

**Tunnel (optional)** — a signed TCP port-forward between cluster members,
authenticated the same way as gossip traffic, for reaching a service on one
node's network from another's without a separate VPN.

**HDGL-carried DNS forwarding (optional)** — resolve through a sibling cluster
node instead of a direct upstream: configure `hdgl://peer-ip` as one of this
node's upstreams, and the query goes out as an authenticated cluster frame
rather than recognizable DNS/DoT/DoH traffic, with the sibling doing the
actual resolution over its own real upstreams. Useful when that leg of the
path — say, between a home node and one on a VPS — shouldn't look like DNS
traffic on the wire. It only works between nodes that already share
`LN_CLUSTER_SECRET`; it isn't a transport public resolvers like Cloudflare or
Quad9 can speak, since they don't know that secret.

---

## Configuration

Everything is an environment variable; see
[`deploy/zchg-hole.env.example`](deploy/zchg-hole.env.example) for the full,
commented list, or the dashboard's System tab for the same list with a save
button on every field. The System tab also has one-click **mode presets** —
Recursive (root hints), Recursive + DNSSEC (hardened), Forwarding (DoH),
Forwarding (DoT), HA / Mesh (cluster redundancy), and Restore defaults.
Presets are exclusive: applying one first returns every preset-managed setting
(`ZH_ITERATIVE`, `ZH_DNSSEC`, `ZH_HDGL_UPSTREAM`, and any `ZH_UPSTREAMS`,
`ZH_SYNC_INTERVAL` or `ZH_DNSSEC_TA` value a preset put there) to its default,
then applies its own, so two presets never mix. Values you typed by hand, such
as your own upstream list, are kept; only Restore defaults resets those, and
it asks first. Settings no preset manages (lists, groups, DHCP, peers, the
admin token) are never touched. Nothing a preset touches is
restart-required, so switching modes takes effect on the next query. The
essentials:

| Variable | Purpose |
|---|---|
| `LN_LOCAL_NODE` | this node's LAN address (required) |
| `LN_CLUSTER_SECRET` | shared HMAC key for cluster/admin auth (required) |
| `LN_HTTP_PORT` | admin UI / API / cluster-frame port (default `8080`) |
| `ZH_DNS_PORT`, `ZH_DNS_BIND` | DNS listener (default `53` / `0.0.0.0`) |
| `ZH_UPSTREAMS` | forwarding upstreams — `ip`, `tls://ip#name`, `https://ip/dns-query#name` |
| `ZH_ITERATIVE`, `ZH_DNSSEC` | resolve from root hints; validate DNSSEC locally |
| `ZH_DNSSEC_TA` | override the built-in root trust anchor(s): a file of `keytag algo digesttype digest-hex` lines, one anchor per line |
| `ZH_ITER_DEBUG` | log *why* a root-hints resolution failed (out of time budget, no usable server, glue-less-NS depth limit, stuck CNAME chain) to stderr — off by default, since root-hints mode treats every query this way and logging every miss would otherwise be noisy |
| `ZH_BLOCK_MODE` | `null` \| `nxdomain` \| `ip` response for blocked queries |
| `ZH_DATA_DIR` | where lists, history, and TLS material live (default `/var/lib/zchg-hole`) |
| `ZH_ADMIN_TLS_PORT` | HTTPS admin port (default `8443`) |
| `ZH_DHCP`, `ZH_DHCP_RANGE` | enable DHCPv4 and its address pool |
| `ZH_DHCP6`, `ZH_DHCP6_RANGE`, `ZH_DHCP6_IFACE` | enable DHCPv6 and its address pool (interface required, for multicast) |
| `ZH_PEERS` | seed a peer explicitly if mDNS discovery can't reach it |
| `ZH_TUNNEL*` | enable and configure the optional port-forward tunnel |
| `ZH_HDGL_UPSTREAM` | answer inbound HDGL-forwarded DNS queries from cluster peers |
| `ZH_ENV_FILE` | where the daemon itself reads/writes config (default `/etc/zchg-hole.env`) — lets dashboard edits persist even without systemd |

Data lives under `$ZH_DATA_DIR`: `adlists.txt`, `custom.tsv`, `groups.conf`,
`local.hosts`, `forward.conf`, `dhcp.static`, `dhcp.leases`, `dhcp6.static`,
`dhcp6.leases`, `dhcp6.duid`, `queries.log`, `longterm.txt`, `tls/`,
`admin.token`.

Migrating from Pi-hole: `tools/import-pihole.sh` converts its lists (regex
entries land in a form you copy into `custom.tsv`'s `F` lines, or re-add from
the dashboard).

---

## Building

```bash
make build        # compile the daemon → bin/zchg_daemon
make debug         # build with debug symbols
make bench         # compile the throughput/latency benchmark tool
make test-hole     # run the sinkhole test suite (needs python3-dnspython, openssl)
make clean         # remove build artifacts
```

Requirements: GCC 7+ or Clang, OpenSSL development headers, a POSIX system
(Linux or macOS).

`bin/zchg_daemon --selftest` runs real startup and a live HMAC + cluster
round-trip without binding to privileged ports twice; it's wired into the
provided systemd unit as `ExecStartPre` so a broken config fails the service
start instead of serving traffic half-configured.

### Project layout

```
include/            protocol, DNS, DHCP, HDGL and cluster headers
src/
  zchg_main.c        entry point, configuration, signal handling
  zchg_lattice.c      phi-spiral strand routing, peer EMA
  zchg_frame.c        frame serialization, HMAC signing, frame pool
  zchg_transport.c    peer connection pooling, async I/O
  zchg_gossip.c       binary gossip protocol, cluster convergence
  zchg_ch0.c          authenticated covert channel riding the frame header
  zchg_fileswap.c      strand-addressed distributed file cache
  zh_core.c, zh_worker.c   sinkhole daemon loop, worker threads
  zh_dns.c, zh_iter.c, zh_dnssec.c   DNS answering, iterative resolution, DNSSEC
  zh_dhcp.c           DHCPv4 server, cluster-aware range split, replicated leases
  zh_dhcp6.c          DHCPv6 server (mirrors zh_dhcp.c 1:1), same replication
  zh_cluster.c        shared cluster pool-split helper used by both DHCP servers
  zh_mdns.c           peer discovery
  zh_tunnel.c         Phase 6 authenticated TCP tunnel
  zh_hdglfwd.c        HDGL-carried DNS forwarding between cluster nodes
  zh_config.c         settings registry: every env var, env-file read/write, live-apply
  zh_lists.c, zh_sync.c   blocklists/groups, cluster list sync
  zh_api.c, zh_web.c   admin JSON API, embedded dashboard
  zh_tls.c            HTTPS for the admin surface
  zh_selftest.c       --selftest implementation
web/dashboard.html    dashboard source (embedded into zh_web.c at build time)
deploy/               systemd unit, install script, Proxmox LXC script, env example
scripts/               optional helpers (force-DNS firewall rule, gravity updater)
```

### Transport layer benchmark

The gossip/frame transport underneath the sinkhole is benchmarked separately
from DNS throughput:

```bash
make bench
./bin/zchg_bench 127.0.0.1 8090 30 1000    # 30 s, 1000 concurrent connections
```

Expect 200K+ req/sec and sub-millisecond P99 latency on the raw frame path;
this measures the cluster transport, not DNS query throughput, which is
bounded by upstream resolver latency and cache hit rate instead.

---

## Not yet implemented

DHCPv6 Prefix Delegation (IA_PD) is not built — stateful IA_NA address leases
only, by design. A second, independent DHCP server on the same network will
race this one — run exactly one. See [`README-HOLE.md`](README-HOLE.md) for
the full list of what's verified, what isn't (including DHCPv6's live-exchange
test coverage, which needs a real IPv6 stack to run), and what changed release
to release.

## :page_facing_up: License

NGINX-derived files retain their original licensing. All diverging files are property of ZCHG.org. See `LICENSE` and the [legal notice](https://zchg.org/t/legal-notice-copyright-applicable-ip-and-licensing-read-me/440).
