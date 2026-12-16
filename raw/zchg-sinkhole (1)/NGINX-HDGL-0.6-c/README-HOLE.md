# ZCHG Sinkhole 0.2 — Pi-hole replacement on ZCHG v0.6

One C binary: DNS (UDP/TCP, IPv4+IPv6, DoT/DoH upstreams), blocking (gravity, wildcard, regex, per-group),
DHCPv4, HTTPS admin UI/API, persistent history, multi-node list sync.

## Install on Proxmox (LXC)
On the Proxmox host, with `zchg-sinkhole.zip` in the current directory:

    IP=192.168.1.2/24 GW=192.168.1.1 ./proxmox-create-lxc.sh zchg-sinkhole.zip      # script is in deploy/

(unzip once on the host to get `deploy/proxmox-create-lxc.sh`). It creates a Debian 12 CT (1 core, 256 MB, 2 GB),
installs, and prints the dashboard URL + admin token. Add `DHCP_RANGE=192.168.1.100,192.168.1.200` to also run DHCP
(turn the router's DHCP off first). Already have a Debian/Ubuntu box/CT? Unzip and run `sh deploy/install.sh`.
Then point your router's DHCP DNS at the container.

## What changed from 0.1
| Gap | Now |
|---|---|
| Single-threaded / TCP blocking | Worker threads: TCP, DoT, DoH upstream I/O and list parsing never block DNS; TCP *clients* are async |
| DoT/DoH upstreams | `tls://ip#name`, `https://ip/dns-query#name`, certificates verified, connections reused |
| DNSSEC | **Trusted validating upstream model**: AD bit kept only when it arrived over a verified TLS channel, stripped otherwise. Local validation is NOT implemented |
| Regex blocking | POSIX ERE allow/deny entries (max 256), synced between nodes |
| Per-client groups | 8 groups; client IP/CIDR → group; per-group blocking on/off, gravity lists on/off, entry scoping |
| IPv6 | Dual-stack listeners, AAAA/PTR local records, v6 ACL/clients/upstreams (HTTP cluster port stays IPv4) |
| Restart-surviving history | Last 24 h replayed from `queries.log`; hourly long-term totals (400 days) in `longterm.txt` |
| DHCP | DHCPv4 server, pool, reservations, lease hostnames in DNS |
| Plain HTTP admin | HTTPS (auto self-signed cert, or your own); plain HTTP loopback-only by default |
| UI | Tabs: dashboard (24 h + 30 d), query log (filter, one-click allow/block), lists, groups/clients, adlists, local DNS, DHCP, system |

## Files / settings
See `deploy/zchg-hole.env.example`. Data in `/var/lib/zchg-hole`: `adlists.txt`, `custom.tsv`, `groups.conf`,
`local.hosts`, `forward.conf`, `dhcp.static`, `dhcp.leases`, `queries.log`, `longterm.txt`, `tls/`, `admin.token`.
Pi-hole migration: `tools/import-pihole.sh` (regex entries now import as regex: edit the script's type 2/3 output into `custom.tsv` `F` lines or re-add in the UI).

## Tests
`make test-hole` (needs python3-dnspython, openssl). Verified: all suites pass, also under ASan/UBSan, plus 30k fuzzed packets.

## Not verified / not built
- **Not run here:** the Proxmox script (`pct`) and systemd start; IPv6 on a live socket (sandbox has no IPv6); DoH
  (code written, tested only for DoT); DHCP with real broadcast clients (tested via unicast to the server).
- **Not built:** local DNSSEC validation, DHCPv6, DHCP failover, per-group adlists (gravity is on/off per group),
  group/DHCP-reservation sync between nodes, config editing for upstreams/DHCP settings in the UI (environment file).
- A second DHCP server on the network will conflict; run exactly one.
