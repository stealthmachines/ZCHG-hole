<a href="https://zchg.org"><picture><source media="(prefers-color-scheme: dark)" srcset="web/zchg-logo-dark.png"><img alt="zCHG.org" src="web/zchg-logo-light.png" height="72"></picture></a>

# ZCHG Sinkhole v0.06

<p align="center"><img src="docs/stealth-lanes.svg" alt="Animation: one packet crosses six gates; at each gate part of what a watcher could read is removed or turned to noise, until only identical noise squares remain" width="100%"></p>

*One packet's view of the optional privacy layers, left to right. Each gate removes something a watcher on the wire could read, until only identical noise squares are left. The layers are separate options, **all off by default**, and not one fixed pipeline. The animation illustrates what each layer hides; it is not a capture of real traffic.*

| Gate | What it hides | Setting | Since |
|---|---|---|---|
| 1. Exit via the mesh | The LAN's TCP leaves from another node, so the home ISP sees one connection to your node. | `ZH_TUNNEL_TRANSPARENT` on the gateway, `ZH_TUNNEL_EXIT` on the exit node | redo-v30 |
| 2. Counterless frames | No counter, length or acknowledgement in a step: both ends step the same ring. | The hybrid pipe, `ZH_PIPE=1` (UDP; HTTP when there is no session) | redo-v10 (codec), redo-v29 (as a transport) |
| 3. Keyed mix | Payload and the 12-byte tag are keyed noise. Plain tunnel frames over HTTP are signed, not encrypted. | `ZH_PIPE=1` or `ZH_SEAL=1` | redo-v27 |
| 4. Sealed link | No HTTP request line or header between nodes: a random hello, then a keystream. | `ZH_SEAL=1`, `ZH_SEAL_PORT` | redo-v32 |
| 5. Cover frames | A frame every 250 ms, all 1,024 bytes, the rest keyed noise; peers are admitted by a digest, not an address. | `ZH_CONCEAL=1` with `ZH_CONVERGE=1` | redo-v31 |
| 6. Onion shells | The node's own DoT and DoH lookups pass through mesh peers, one layer peeled per hop (the Tor preset uses 2 hops; up to 6 are allowed). | `ZH_ONION=1`, `ZH_ONION_HOPS` | redo-v33, redo-v40 |

What it does not hide: size, timing and the peer's address on a sealed link. The keyed mix has not been analysed as a cipher, and the onion path has no forward secrecy and no cover traffic. None of it has been tested against a real observer. A fuller animation is in [docs/stealth-lanes.html](docs/stealth-lanes.html) (download it and open it in a browser).

- **IPv6 in 0.06:** the exit also carries IPv6 (`ZH_TUNNEL_V6=1`). The hybrid pipe, the onion path and mDNS are still IPv4 only.

[zchg.org](https://zchg.org) · [Project forum thread](https://zchg.org/t/1271) · [GitHub](https://github.com/stealthmachines/ZCHG-hole/) · [Release notes](README-HOLE.md) · [Tests and benchmarks](RESULTS.md)

A DNS sinkhole, DHCP server, and cluster, built as one C binary (the only outside library is OpenSSL, used for TLS and DNSSEC; the pipe, the onion circuits, the sealed links and the tunnel use none).

**This is version 0.06** (`ZH_VERSION` in `include/zchg_hole.h`, shown in the dashboard header; source tag `redo-v42`). The release notes are in [README-HOLE.md](README-HOLE.md), the ledger of every tag in [VERSIONS.md](VERSIONS.md).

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

On a Linux machine (a container is fine), as root, from the unpacked folder:

```bash
sh install.sh
```

That is the whole install. It uses the prebuilt `bin/zchg_daemon` if it runs on your machine (otherwise it builds one: it needs `make`, a C
compiler and the OpenSSL headers), installs one service, makes a random cluster secret, starts it, and prints the dashboard address, the admin token,
the DNS address and one more line, like this:

```
  Add another node: on that machine, in this same folder, run
      sh install.sh join 192.168.1.2 <the secret>
```

Run that line on each further machine. It ends by printing the last step: on the node you joined, run `sh install.sh peer <the new node's ip>` so that
node knows the newcomer too (it restarts once). Then they are one cluster: lists, leases and settings sync, and each node keeps answering if another goes
down. Then point your router's DHCP DNS (or any client) at a node's address.

Other commands: `sh install.sh status`, `sh install.sh uninstall` (keeps your data), `sh install.sh peer <ip>`. Re-running `sh install.sh` upgrades the
program and keeps your settings; the old program is kept as `/opt/zchg-hole/zchg_daemon.previous`.

By default the node resolves names itself from the root servers, so no resolver company sees your names. To forward instead:
`UPSTREAMS="tls://1.1.1.1#cloudflare-dns.com" sh install.sh`. To also hand out addresses: `DHCP_RANGE=192.168.1.100,192.168.1.200 sh install.sh`
(turn the router's own DHCP off first). On Ubuntu, `systemd-resolved` holds port 53: set `DNSStubListener=no` in `/etc/systemd/resolved.conf` first.

Prefer to do it by hand: `make build`, copy `deploy/zchg-hole.env.example` to `/etc/zchg-hole.env`, set `LN_LOCAL_NODE` and `LN_CLUSTER_SECRET`, run
`./bin/zchg_daemon`. On Proxmox, `deploy/proxmox-create-lxc.sh` makes a container and installs into it.

### The dashboard: presets, blends and the safety net

Open `https://<node>:8443/admin`, tab System. **Mode presets** are named bundles of settings (resolve yourself, DNSSEC, forward over TLS/HTTPS, mesh,
the pipe codecs, sealed links, and more). Pick goals and the presets that serve them rise to the top; drag presets onto the blend dot to combine them,
draw the "spider web" of what you want and let the node propose the blends, or press "New palette" for new ones. Every blend is checked by the node's
foresight rules and **mended so it cannot be a dud**; the dashboard lists what it adjusted. Switch on **Experimental mode** to see and apply the
combinations that will not work. See [PRESETS.md](PRESETS.md).

**Safety net.** After any setting is changed the node asks itself for a first-party name (`zchg.org`) about 30 seconds later. If it cannot answer, it puts
the last known good configuration back and restarts itself; a configuration that keeps crashing is put back after a few starts. This is per node and a
change is never pushed to the others, so one bad change cannot take the whole network down. The dashboard shows the last known good configuration and
has a "Restore last known good now" button. `ZH_RECOVER=0` turns it off; `ZH_RECOVER_NAME` and `ZH_RECOVER_SECS` change the name and the wait.

## Using the dashboard

One page, served from the daemon itself, at `https://<node>:8443/admin` (self-signed certificate unless you bring your own; plain HTTP on `LN_HTTP_PORT` is loopback-only unless opened up). It has a sign-in screen, a header, a left menu and seven tabs. Everything it shows comes from the node's JSON API (`/api/...`); nothing is loaded from outside.

**Signing in.** Paste the admin token and press the button. The installer prints it; it is also the file `admin.token` in the data directory (`/var/lib/zchg-hole/admin.token`). The token is kept only for the browser session ("Sign out" forgets it). After too many wrong tries the node answers "too many attempts".

**Lost your token?** Nothing is lost: the node keeps it in a file. On the machine that runs the node, read it with `sudo cat /var/lib/zchg-hole/admin.token`. If the node runs in a Proxmox container, run this on the Proxmox host instead: `pct exec <container-id> -- cat /var/lib/zchg-hole/admin.token`. Then open `https://<node-address>:8443/` (the certificate is self-signed, so the browser warns once) and paste it. To choose your own token, set `ZH_ADMIN_TOKEN=` (at least 20 characters) in `/etc/zchg-hole.env` and restart with `systemctl restart zchg-hole`; the restart interrupts DNS for a moment. The data directory is whatever `ZH_DATA_DIR` says, so if you changed it, look for `admin.token` there.

**Header (always visible).** The zCHG.org logo (links to zchg.org); the daemon version (`v0.06`); a blocking indicator ("blocking ON" or "blocking OFF"); and three buttons: **Pause 5 min** turns blocking off for five minutes and then back on by itself; **Toggle** turns blocking on or off until you press it again; **Sign out**.

**Left menu.** The seven tabs below, then links to zchg.org, the project forum, GitHub, the release notes and the tests and benchmarks.

### Dashboard

Eight counters: queries, blocked (with the percentage), cached, forwarded, failed, clients, gravity (how many domains the adlists hold; "reloading" while it updates) and regex rules. Under them: a 24-hour bar chart (red is the blocked part), a 30-day chart, three top-ten tables (permitted domains, blocked domains, clients) and the upstream table: address, protocol, whether the TLS identity was verified, smoothed round-trip time, answers and failures. Use it to see at a glance whether the node is answering and which upstream it prefers.

### Queries

The query log (up to the amount kept in memory; the last 24 hours are restored after a restart). Filters: **domain contains**, **client**, **group id**, and a status menu (all, blocked by gravity, blocked by denylist, blocked by CNAME, cached, forwarded, local, failed). Each row shows time, client, group, record type, domain, status and milliseconds, and a button: **Block** adds the domain to the deny list, **Allow** (on a blocked row) adds it to the allow list, both with the comment "from query log". With `ZH_PRIVACY` above 0 the log hides what it was told to hide (domain or client).

### Lists

- **Allow / deny:** exact, wildcard or regex entries (type the domain or the regex, an optional comment, and the groups it applies to: `all` or numbers like `0,1`). **Add** saves; **remove** deletes. These sync to the other nodes.
- **Adlists:** URLs of hosts-style lists. **Add** subscribes, **Update now** downloads again, **Reload** re-reads the downloaded files, **remove** unsubscribes. The header line shows how many domains are loaded.
- **Check a domain:** type a name and press **Check** to see whether it would be blocked, by which list, or why not.

### Groups

- **Groups:** a name, whether the group **blocks**, and whether it **uses the downloaded lists** (gravity). **Add group** creates it (up to eight; group 0 is the default), **delete** removes it.
- **Clients to group:** an address or a network (for example `192.168.1.50`, `10.0.0.0/24`, `fd00::/64`) and a group; the longest matching prefix wins and a client that matches nothing uses group 0. **Assign** saves, **remove** deletes. Group definitions do not sync between nodes.

### Local

**Local DNS records:** a name and an address (A or AAAA), for names only your network should know. **Add** saves, **remove** deletes. The reverse (PTR) lookup is automatic. DHCP leases also appear here as names.

### DHCP

Two sections, DHCPv4 and DHCPv6. Each shows whether the server is on ("OFF" says which settings turn it on: `ZH_DHCP`, `ZH_DHCP_RANGE`, and for DHCPv6 also `ZH_DHCP6_RANGE`, `ZH_DHCP6_IFACE`), how this node's share of the pool was split between the cluster's members, and the current leases, each with its time left and a remove button. **Static reservation** (DHCPv4: MAC address, IP, hostname; DHCPv6: client DUID in hex, IAID, IP, hostname) pins an address to a client; **Reserve** saves, **remove** deletes. Reservations and leases replicate between nodes.

### System

From top to bottom:

1. **Restart bar.** Settings marked "restart" in the table below are saved at once but take effect only after a restart; **Restart service now** asks the daemon to leave and the service manager starts it again (DNS is interrupted for a few seconds).
2. **Mode presets.** The colour wheel; see "The wheel" below.
3. **Upstream resolvers (tried fastest-first).** A builder instead of typed spec strings: the current list with **Remove**, and a form to **Add upstream**: pick the protocol (plain DNS over UDP, TCP, DNS-over-TLS, DNS-over-HTTPS, or "Forward to cluster peer (HDGL)") and type the address (`ip`, or `ip/path#name` for DoT and DoH, or the peer address for HDGL). With none configured, the node resolves from the root hints instead.
4. **HDGL-carried DNS forwarding.** A switch to answer queries forwarded to this node by its peers, and a menu of cluster peers with **Add as upstream** to forward through one of them.
5. **Settings by category** (Cluster, Network, Upstreams, Blocking, Cache, Admin, DHCP, DHCPv6, Pipe, Tunnel, System): every setting in "Every dashboard setting" below, each with its help text and its own **Save**. A secret shows "(unchanged - type to replace)" and is never sent back to the page. A setting that applies at once says "applied - active now, no restart needed"; one that needs a restart says "saved - restart required".
6. **Cluster status.** The peers, how many syncs this node has pushed and applied, and **Push sync now**.
7. **Cache.** Entries used and capacity, hits and misses, and **Flush cache**.
8. **Safety net** (inside the presets section). Whether it is on, what name it probes, when the last known good configuration was saved, and **Restore last known good now**.

### The wheel (System, "Mode presets")

The wheel is a Venn diagram of the presets (dots), the wire and codec options and the daemon switches, in three circles: **resolves itself**, **mesh**, **encrypted or hidden**. A ringed dot means the choice relies on a third party.

- **Pick goals** (High bandwidth, Analog-like (wave-shaped), Stealth / camouflage, Invisible to the ISP, Passes legacy audits, No third party, Cheap on repeats, Mesh and redundancy, Highly available). The presets that serve all of them rise to the top; if none does, the closest partial matches are listed.
- **Hover** a dot for its details (what it sets, its wire cost, the third parties it needs); **click** a dot to pin it and press **Apply**. Options that are not setting bundles (the codecs and some switches) have no Apply; PRESETS.md lists their switches.
- **Two restores.** **Restore defaults** puts only the preset-managed resolver and mode settings back (a light undo; it asks first because it also resets an upstream list you typed). **Restore to a basic sinkhole** also turns the pipe, seal and converge off and clears the peers and every tunnel role, so the node stops talking to its cluster. On a node with peers it counts as Experimental (below). **If this node is a LAN's gateway through the tunnel** (a firewall rule redirects the LAN's TCP to `ZH_TUNNEL_LISTEN`), take that firewall rule out first: the reset clears the tunnel, and a redirect with nothing listening stops every TCP connection of that LAN. The daemon does not own the firewall rules, so it cannot remove them.
- **Blends.** Drag a preset dot onto the diamond blend dot to stack presets (a later one wins where they overlap); drag the diamond into a circle to add what that circle means; edit any value below the wheel. **Apply blend** writes it. **Save blend** names it (kept in this browser) and **Load** and **Delete** manage saved blends. **New palette** proposes twelve new blends that are not duds; **Invent from my web** lets you drag the points of a spider web (0 to 3 per goal) and proposes the closest blends; **Judge all blends** has the node judge every stack of up to three presets in every order; **Show more** and **Load into blend** page through the results.
- **Mending.** Every blend is checked by the node's foresight rules and mended so it cannot be a dud; the page lists what it changed.
- **Experimental mode (the checkbox).** Off: only choices that work flawlessly on this node are offered, and anything that would not is hidden with a note saying why (for example "needs peers", or "would change the seal on a clustered node, which both ends must do together"). On: nothing is hidden or mended; duds are shown, marked, and can be applied. Use it for a lone test node, or to take a node out of its cluster.
- **Safety net.** After any change the node asks itself for `zchg.org` about 30 seconds later and also checks that peers still answer. If it cannot, it puts the last known good configuration back and restarts itself; a configuration that keeps crashing is put back after three starts. It protects this node only and never pushes a change to others. A setting you clear that makes the daemon refuse to start (or stops DNS) is therefore put back; use **Restore to a basic sinkhole** first, then clear what is left.

## Every dashboard setting

The System tab lists every setting below, grouped as here, each with a **Save**. "Applies: at once" means the node uses the new value immediately; "restart" means it is saved at once and used after a restart (the dashboard says which). The same names go in `/etc/zchg-hole.env` as `NAME=value`, one per line; `deploy/zchg-hole.env.example` is a commented example. A secret is never shown again once saved. To clear a setting, save it empty; if clearing it stops the node from starting or answering, the safety net puts the old value back (see "Using the dashboard").

#### Cluster

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `LN_LOCAL_NODE` | str | (empty) | restart | This node's own address in the cluster lattice (required). IPv4 or IPv6. |
| `LN_CLUSTER_SECRET` | str | (secret, never shown) | restart | Shared secret HMAC-authenticating every cluster frame (required, keep it out of logs). |
| `LN_HTTP_PORT` | int | `8080` | restart | TCP port the cluster frame transport (gossip/sync/tunnel/HDGL-forward) listens on. |
| `LN_BIND` | str | (empty) | restart | Local address the cluster frame transport and the admin port bind to: an IPv4 or an IPv6 address, or empty for both (one IPv6 dual-stack socket). An IPv4 address means IPv4 only. |
| `LN_SIMULATION` | bool | `0` | restart | Base transport simulation mode - leave off outside development. |
| `ZH_PEERS` | str | (empty) | restart | Comma-separated sibling node addresses (IPv4 or IPv6) for gossip, list sync, the tunnel, and HDGL DNS-forwarding. List an IPv6 peer on every node that should reach it: gossip carries 32-bit addresses and cannot introduce one. |
| `ZH_PEER_PORT` | int | `8080` | restart | Port used to reach ZH_PEERS (defaults to LN_HTTP_PORT). |
| `ZH_SYNC_INTERVAL` | int | `300` | at once | Seconds between automatic list-sync pushes to peers. |

#### Network

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_HOSTNAME` | str | `zchg.hole` | at once | Hostname this resolver answers for itself. |
| `ZH_DOMAIN` | str | `lan` | at once | Local domain used for DHCP client hostnames. |
| `ZH_DNS_PORT` | int | `53` | restart | UDP/TCP port the DNS resolver listens on. |
| `ZH_DNS_BIND` | str | `0.0.0.0` | restart | IPv4 address the resolver listens on ('off' or empty disables IPv4). |
| `ZH_DNS_BIND6` | str | `::` | restart | IPv6 address the resolver listens on ('off' or empty disables IPv6). |
| `ZH_OPEN` | bool | `0` | at once | Answer any client, not just RFC1918/ACL-allowed ones. Do not expose to the open internet. |
| `ZH_ALLOW_NETS` | str | `127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10` | at once | CIDRs allowed to query this resolver. |
| `ZH_RATE_LIMIT` | int | `1000` | at once | Max queries per client per 60s (0 disables the limit). |
| `ZH_AAAA` | bool | `1` | at once | Answer AAAA (IPv6 address) questions. Off: every AAAA question gets an empty answer, so clients use IPv4 only; for a gateway whose exit carries IPv4 only. Local records still answer. |
| `ZH_PRIVACY` | int | `0` | at once | Query-log redaction: 0 full, 1 hide client IP, 2 hide domain, 3 no log at all. |
| `ZH_QUERY_LOG` | bool | `1` | at once | Persist the query-log ring to disk so it survives a restart. |

#### Upstreams

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_UPSTREAMS` | str | `1.1.1.1,9.9.9.9` | at once | Comma-separated upstream resolvers: plain IP (UDP), tcp://ip, tls://ip#name, https://ip/path#name, or hdgl://peer-ip to forward over the cluster carrier. |
| `ZH_ITERATIVE` | bool | (empty) | at once | Force root-hints iterative resolution on (1) or off (0); unset auto-enables it only when ZH_UPSTREAMS is empty. |
| `ZH_DNSSEC` | bool | `0` | at once | Validate DNSSEC locally for iterative queries whose client set the DO bit. |
| `ZH_DNSSEC_TA` | str | (empty) | at once | Override DNSSEC root trust anchor (defaults to the built-in root KSK). |
| `ZH_HDGL_UPSTREAM` | bool | `0` | at once | Answer inbound HDGL-forwarded DNS requests from cluster peers, resolving on their behalf. |

#### Blocking

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_BLOCK_MODE` | str | `null` | at once | How blocked queries are answered: null, nxdomain, or ip. |
| `ZH_BLOCK_IP` | str | `0.0.0.0` | at once | IPv4 returned for blocked A queries when ZH_BLOCK_MODE=ip. |
| `ZH_BLOCK_IP6` | str | (empty) | at once | IPv6 returned for blocked AAAA queries when ZH_BLOCK_MODE=ip (optional). |
| `ZH_GRAVITY_INTERVAL_H` | int | `168` | at once | Hours between automatic gravity (blocklist) updates. |
| `ZH_GRAVITY_SCRIPT` | str | `./scripts/zchg-gravity` | at once | Script run to refresh gravity lists. |

#### Cache

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_CACHE_SIZE` | int | `16384` | restart | Maximum cached answers - a fixed-size table allocated at startup. |
| `ZH_CACHE_MIN_TTL` | int | `0` | at once | Floor applied to cached TTLs, in seconds. |
| `ZH_CACHE_MAX_TTL` | int | `86400` | at once | Ceiling applied to cached TTLs, in seconds. |

#### Admin

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_ADMIN_TOKEN` | str | (secret, never shown) | at once | Bearer token for this API/dashboard (auto-generated and saved on first run if unset). |
| `ZH_ADMIN_TLS_PORT` | int | `8443` | restart | HTTPS port for the admin API/dashboard (0 disables it). |
| `ZH_ADMIN_PLAIN` | str | `loopback` | at once | Plain-HTTP admin access: 0 off, 1 any client, loopback (default) loopback only. |
| `ZH_TLS_CERT` | str | (empty) | restart | Admin TLS certificate path (self-signed cert auto-generated if unset). |
| `ZH_TLS_KEY` | str | (empty) | restart | Admin TLS private key path. |
| `ZH_TLS_CA_FILE` | str | (empty) | restart | CA bundle used to verify DoT/DoH upstream certificates (system trust store if unset). |

#### DHCP

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_DHCP` | bool | `0` | restart | Enable the built-in DHCPv4 server. |
| `ZH_DHCP_IFACE` | str | (empty) | restart | Interface the DHCP server binds/broadcasts on (optional). |
| `ZH_DHCP_RANGE` | str | (empty) | restart | Lease pool, as first,last - e.g. 192.168.1.100,192.168.1.200 (required when ZH_DHCP=1). |
| `ZH_DHCP_ROUTER` | str | `0.0.0.0` | restart | Default gateway handed to DHCP clients. |
| `ZH_DHCP_NETMASK` | str | `255.255.255.0` | restart | Subnet mask handed to DHCP clients. |
| `ZH_DHCP_DNS` | str | (empty) | restart | DNS server option handed to DHCP clients (defaults to this node). |
| `ZH_DHCP_DOMAIN` | str | (empty) | restart | Domain search option handed to DHCP clients (defaults to ZH_DOMAIN). |
| `ZH_DHCP_LEASE_H` | int | `24` | restart | Lease lifetime, in hours. |
| `ZH_DHCP_PORT` | int | `67` | restart | DHCP server UDP port (change only for testing). |
| `ZH_DHCP_CLIENT_PORT` | int | `68` | restart | DHCP client UDP port (change only for testing). |

#### DHCPv6

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_DHCP6` | bool | `0` | restart | Enable the built-in DHCPv6 server. |
| `ZH_DHCP6_IFACE` | str | (empty) | restart | Interface to bind and join the ff02::1:2 multicast group on (required when ZH_DHCP6=1). |
| `ZH_DHCP6_RANGE` | str | (empty) | restart | Lease pool within one /64, as first,last - e.g. fd00::100,fd00::200 (required when ZH_DHCP6=1). |
| `ZH_DHCP6_DNS` | str | (empty) | restart | DNS server option handed to DHCPv6 clients (defaults to this node's IPv6 address). |
| `ZH_DHCP6_DOMAIN` | str | (empty) | restart | Domain search option handed to DHCPv6 clients (defaults to ZH_DOMAIN). |
| `ZH_DHCP6_LEASE_H` | int | `24` | restart | Lease lifetime, in hours. |
| `ZH_DHCP6_PORT` | int | `547` | restart | DHCPv6 server UDP port (change only for testing). |
| `ZH_DHCP6_CLIENT_PORT` | int | `546` | restart | DHCPv6 client UDP port (change only for testing). |

#### Pipe

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_PIPE` | bool | `0` | restart | Carry cluster frames (forwarded DNS, tunnel, sync, leases, gossip) to peers on the hybrid pipe (UDP, authenticated and encrypted with a key derived from the cluster secret). Peers with no pipe session keep using HTTP. |
| `ZH_PIPE_CODEC` | str | `hybrid` | at once | The wire codec this node sends pipe frames with: hybrid (genome and dense steps, fewest bytes), plain (encrypted bytes, no coding), spiral8 (bytes as Spiral8 dense step frames) or wave (the aether wave link, bytes shaped as waves). The receiving end needs no setting. |
| `ZH_PIPE_PORT` | int | `0` | restart | UDP port of the pipe on every node (0 = the cluster's peer port number). |
| `ZH_PIPE_DIR` | str | (empty) | restart | Directory where the pipe keeps its learned genomes between restarts (empty = memory only). |
| `ZH_PIPE_PEERS` | str | (empty) | restart | Addresses (comma separated) the pipe accepts sessions from but never starts one toward: a node behind NAT, as the public address you see it at. Its frames still need its own address in ZH_TUNNEL_NAT_PEERS. |
| `ZH_PIPE_BIND` | str | (empty) | restart | Address the pipe's UDP socket binds to (empty = this node's own address). |

#### Tunnel

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_TUNNEL` | bool | `0` | restart | Enable the TCP-over-cluster tunnel. |
| `ZH_TUNNEL_LISTEN` | str | (empty) | restart | Local address:port the tunnel accepts connections on (the "home" side). |
| `ZH_TUNNEL_TRANSPARENT` | bool | `0` | restart | Home node as the LAN's gateway: the firewall REDIRECTs every TCP connection to ZH_TUNNEL_LISTEN, its real destination is carried through the tunnel and dialed from the exit node, and only addresses this sinkhole answered for are opened. |
| `ZH_TUNNEL_V6` | bool | `0` | restart | Gateway for IPv6 too: the tunnel also listens on `[::]` at the `ZH_TUNNEL_LISTEN` port, and the firewall redirects IPv6 TCP to it (`zchg-gateway.sh` with `V6=stack`). Only AAAA answers this sinkhole gave out are carried; the exit dials public IPv6 addresses only. Off: IPv6 from the LAN is blocked (`V6=block`). |
| `ZH_CONVERGE` | bool | `0` | restart | Admit cluster peers by a converged state (a digest each node folds toward its peers, locked within Hamming 3), not by the address a frame comes from. |
| `ZH_CONCEAL` | bool | `0` | restart | With ZH_CONVERGE: send the digest frame every ZH_CONCEAL_MS (250 ms) at one size (ZH_CONCEAL_BYTES, 1024) filled with keyed noise, so the link is never quiet on the wire. |
| `ZH_ONION` | bool | `0` | restart | Run this node as an onion relay (layered keyed-mix circuits for your own mesh; not the Tor network). The relay key is derived from LN_CLUSTER_SECRET and this node's address unless you set ZH_ONION_KEY. |
| `ZH_ONION_HOPS` | int | `0` | restart | Send this node's upstream DoT/DoH connections through a circuit of this many mesh peers (1 to 3; the last is the exit, the tunnel peer when there is one) instead of dialling the provider directly. Each peer must run the relay (ZH_ONION=1). If no circuit can be built the query fails; it never goes out directly. 0 = off. |
| `ZH_ONION_PORT` | int | `9950` | restart | TCP port of the onion relay. |
| `ZH_ONION_KEY` | str | (secret, never shown) | restart | Optional: this relay's own secret, 64 hex characters (zchg_daemon --onion-key makes one). Leave empty to use the key derived from the cluster secret; a typed key means clients that share only the cluster secret cannot build circuits through this node. |
| `ZH_SEAL` | bool | `0` | restart | Seal the links between nodes: connections go to ZH_SEAL_PORT as a keyed stream with no HTTP on the wire (needs ZH_SEAL_PORT on both ends). |
| `ZH_SEAL_PORT` | int | `0` | restart | TCP port a node listens on for sealed links from its peers (and dials on theirs). |
| `ZH_TUNNEL_EXIT` | bool | `0` | restart | Exit node: dial only public addresses for tunnelled connections (never loopback, private or link-local). |
| `ZH_TUNNEL_PEER` | str | (empty) | restart | Cluster peer IP the tunnel connects through (the "public host"). |
| `ZH_TUNNEL_DEST` | str | (empty) | restart | Destination address:port the peer dials for each tunneled connection. |

#### System

| Setting | Type | Default | Applies | What it does |
|---|---|---|---|---|
| `ZH_DATA_DIR` | str | `/var/lib/zchg-hole` | restart | Directory for lists, leases, query log, and sync state. |
| `ZH_WORKERS` | int | `64` | restart | Worker thread pool size for blocking upstream I/O (TCP/DoT/DoH/HDGL-forward). |
| `ZH_RUN_USER` | str | (empty) | restart | Unprivileged user to drop to after binding privileged sockets (recommended when run as root). |

#### Settings read from the environment only (not on the dashboard)

These are read by the daemon but have no field on the System tab. Put them in `/etc/zchg-hole.env`.

| Setting | Default | What it does |
|---|---|---|
| `ZH_ENV_FILE` | `/etc/zchg-hole.env` | The file the dashboard writes settings to and the daemon reads. |
| `ZH_RECOVER` | on | `0` turns the safety net off. |
| `ZH_RECOVER_NAME` | `zchg.org` | The name the safety net asks this node for after a change. |
| `ZH_RECOVER_SECS` | `30` | Seconds to wait after a change before checking (3 to 600). |
| `ZH_ITER_DEBUG` | off | Log why a root-hints resolution failed. |
| `ZH_ITER_FAMILIES` | (probed) | `4`, `6` or `46`: which IP families the root-hints resolver uses, instead of probing for a route every 30 s. |
| `ZH_TUNNEL_DEBUG` | `0` | Log each tunnel record (very verbose). |
| `ZH_TUNNEL_PULL` | `0` | A node behind NAT polls its tunnel peer for frames instead of being dialled. |
| `ZH_TUNNEL_NAT_PEERS` | (empty) | Comma-separated peers (at most 8) that sit behind NAT and poll this node. |
| `ZH_CONCEAL_MS` | `250` | With `ZH_CONCEAL`: milliseconds between cover frames (20 or more). |
| `ZH_CONCEAL_BYTES` | `1024` | With `ZH_CONCEAL`: the one frame size (64 to 60000). |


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

## The hybrid pipe (`aether/`; also an optional daemon transport, see README-HOLE.md)

Alongside the daemon there is a second way to carry bytes between your own nodes: the hybrid pipe, built from nothing but libc and libm. A 4096-bit strand ring steps a few
integer additions per symbol; a genome (a fixed-size table) learns the structure of the traffic and codes what it has seen as short runs; every UDP frame carries its own number and
ring step, so **arrival order does not matter** and the sender resends only what is missing. The genome is saved to a checksummed file and both ends compare fingerprints at the start of
a session, so it keeps learning between sessions and can never grow past its table (at most 64 MiB). Live, between three nodes, text-like traffic cost 0.25x to 0.75x of its size on the wire
and got cheaper session by session; random data cost 1.027x; a megabyte of zeros cost 74 bytes. Every transfer arrived exactly. Every datagram is authenticated and every frame body encrypted under a per-session key from a shared secret (`PIPE_KEY`), using only the tree's own keyed mix; what that does and does not show is in [RESULTS.md](RESULTS.md). It is slower than the daemon's own tunnel and is not wired into
the daemon yet. Numbers, method and what was not measured: [RESULTS.md](RESULTS.md). The algebra it is built on is in [tri-emergent/](tri-emergent/AXIOMS.md).

```bash
cd aether && make all && make pipe_test          # build and test the hybrid
export PIPE_KEY=<the shared secret, the same on both ends>
PIPE_GENOME=./peer.genome ./pipe_udp sink 0.0.0.0 9971 <sender-ip>     # receiving end, genome kept in a file
PIPE_GENOME=./peer.genome ./pipe_udp send <receiver-ip> 9971 1048576 json-log blocklist
```

## IPv6

What speaks IPv6 and what does not, from the code and the tests (the lab had no global IPv6, so real-internet IPv6 was not exercised; everything below ran on loopback and on private `fd00::` addresses).

| Part | IPv6 |
|---|---|
| DNS to your devices | Yes: UDP and TCP on `::` and `0.0.0.0`, AAAA answers, local AAAA records, blocking of AAAA, IPv6 reverse lookups, IPv6 client groups. `ZH_AAAA=0` stops giving AAAA answers. |
| Forwarding to an upstream (plain, DoT, DoH) | Yes, an IPv6 upstream is dialled directly. |
| Recursive from the root hints (Recursive, DNSSEC, Standalone, Mesh) | Yes: the 13 root servers over IPv6 as well as IPv4, AAAA glue, IPv6 sockets. A node uses a family only if it has a route for it (checked every 30 s), so a v4-only, a v6-only and a dual-stack network all work. `ZH_ITER_FAMILIES=4`, `6` or `46` forces the choice. |
| Cluster: peers, sync, gossip, HDGL DNS forwarding, tunnel peer, sealed links | Yes: `LN_LOCAL_NODE`, `ZH_PEERS`, `ZH_TUNNEL_PEER` and `ZH_TUNNEL_NAT_PEERS` take IPv6 addresses, and `LN_BIND` empty listens on both families. Inside, an IPv6 node is a 32-bit key in the 240/4 block (reserved space) made from its address, so the frame format did not change. Gossip carries 32-bit addresses, so it cannot introduce an IPv6 peer: list it in `ZH_PEERS` on each node that should reach it. |
| Tunnel and exit | Yes, with `ZH_TUNNEL_V6=1` on the home node: the connection's real IPv6 destination (`IP6T_SO_ORIGINAL_DST`) goes through the tunnel, only if this sinkhole gave out that AAAA, and the exit dials public IPv6 (2000::/3, without documentation, 6to4 and Teredo space). |
| DHCPv6 | Addresses only (IA_NA), no prefix delegation. |
| Hybrid pipe, mDNS discovery, Tor circuits, DHCPv4 | IPv4 only. The pipe has not been tried with an IPv6 peer, and a Tor circuit refuses an IPv6 relay or resolver. |

**Making everything go through this node's stack.** On a gateway, `scripts/zchg-gateway.sh` (see its header) redirects the LAN's TCP to the tunnel and drops everything else it would forward, IPv4 and IPv6. For IPv6 it has three modes: `V6=block` (default: nothing is forwarded over IPv6, and the sender is told at once with ICMPv6 address-unreachable, so an application falls back to IPv4 and through the tunnel instead of waiting), `V6=stack` (IPv6 TCP is redirected to the tunnel's IPv6 listener; set `ZH_TUNNEL_V6=1`), and `V6=off`. It also drops the IPv4 carriers of IPv6, 6in4, 6to4, ISATAP (protocol 41), Teredo (UDP 3544), AYIYA (UDP 5072) and GRE, with counters in `status`, so an app or OS cannot tunnel IPv6 around the node. `ZH_AAAA=0` is the DNS half: clients get no IPv6 addresses to try.

**What it cannot do:** if the LAN's own router advertises IPv6 (router advertisements), a device can reach that router directly and nothing passes this node. Turn IPv6 off on that router, or have it stop advertising. An application that already has an IPv6 literal also bypasses DNS, which is why `block` is the default.

## Configuration

Everything is an environment variable; see
[`deploy/zchg-hole.env.example`](deploy/zchg-hole.env.example) for the full,
commented list, or the dashboard's System tab for the same list with a save
button on every field. The System tab also has one-click **mode presets**: Recursive (root hints), Recursive + DNSSEC (hardened), Forwarding (DoH), Forwarding (DoT), HA / Mesh, Standalone, Tor (DoT lookups through a two-hop circuit of your own mesh), Restore defaults and Restore to a basic sinkhole, then the transport presets (Pipe hybrid, plain, Spiral8 and wave, Sealed, Converge, Transport off). 16 in all; PRESETS.md lists each one. A DNS preset first returns the resolver and mode settings it manages (`ZH_ITERATIVE`, `ZH_DNSSEC`, `ZH_HDGL_UPSTREAM`, `ZH_ONION`, `ZH_ONION_HOPS`, and any `ZH_UPSTREAMS`, `ZH_SYNC_INTERVAL`, `ZH_CACHE_MIN_TTL`, `ZH_CACHE_MAX_TTL`, `ZH_PRIVACY` or `ZH_DNSSEC_TA` value a preset put there) to their defaults and then applies its own, so two DNS presets never mix. A transport preset sets only its own keys, so a codec preset never switches sealing off; Transport off and Restore to a basic sinkhole are the undo for those. Values you typed by hand, such as your own upstream list, are kept; only Restore defaults resets those, and it asks first. Settings no preset manages (lists, groups, DHCP, peers, the admin token) are never touched, except by Restore to a basic sinkhole, which clears the peers and the tunnel roles. A preset that needs a restart says so. The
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
sh tools/zh_test_all.sh   # every test in the tree, including the hybrid (run as root for the resolver test)
python3 tools/dns_bench.py bin/zchg_daemon   # DNS answers per second and latency on loopback
make clean         # remove build artifacts
```

Requirements: GCC 7+ or Clang, OpenSSL development headers, a POSIX system
(Linux or macOS).

`bin/zchg_daemon --selftest` runs real startup and a live HMAC + cluster
round-trip without binding to privileged ports twice; it's wired into the
provided systemd unit as `ExecStartPre` so a broken config fails the service
start instead of serving traffic half-configured.

### Every file

All 153 files of the source tree, by folder (the public release holds 152: it leaves out `tools/public-private-strings.txt`). "Engine" files are the ZCHG core (the v0.6 pure-C lattice, frames and transport the sinkhole sits on); "sinkhole" files are `zh_*`. The daemon's own version, `ZH_VERSION` in `include/zchg_hole.h`, is **0.05**; the "v0.6" in some engine file headers and in the Makefile is the engine's own version and is left as it was.

**Top level**

| File | What it is |
|---|---|
| `README.md` | This file: what the program is, how to install and use it, every file, every dashboard tab and setting. |
| `README-HOLE.md` | Release notes of the sinkhole, version by version (0.3, 0.4.0, 0.05, 0.06), with what was verified live and what was not. |
| `VERSIONS.md` | The ledger of every tagged version (living-v0 to redo-v42): what each added, its wire costs, and how the tags map to release versions. |
| `PRESETS.md` | Every preset, wire option and daemon switch on the dashboard's colour wheel, with its version, use and verdict. |
| `RESULTS.md` | Test and benchmark results with the commands that reproduce them. |
| `BENCHMARK.md` | A batch benchmark of every tagged version of the codecs, run on one machine. |
| `WINNERS.md` | The seven best codecs by effective bandwidth, and the hybrid that came out of them. |
| `Makefile` | Builds the daemon (`make build`), the benchmark tool (`make bench`) and the tests (`make test-hole`, `make test_presets`, `make test_onion`, `make test_iter`, `make test_dnssec`, `make test_hdgl_living`). The first-party check, `make nothirdparty`, is in `aether/Makefile`. |
| `install.sh` | The one-command installer: install, `join`, `peer`, `status`, `uninstall`. Uses the prebuilt `bin/zchg_daemon` if it runs here, else builds. |
| `LICENSE` | The license. |
| `COPYRIGHT.html` | The copyright and licensing notice, a link to the legal notice at zchg.org (kept from the earlier releases of this repository). |
| `.gitignore` | Keeps build output (`bin/`, `obj/`, `*.o`) and old builds (`dist/`) out of the tree. |

**`include/`: headers**

| File | What it is |
|---|---|
| `zchg_hole.h` | The sinkhole's single header: every `zh_*` structure and function, `ZH_VERSION`, and the list of what replaces pihole-FTL, Unbound, Avahi and gravity-sync. |
| `zh_config.h` | The settings registry's interface (the schema behind the dashboard's settings and the env file). |
| `zh_dnssec.h` | DNSSEC validation: DS to DNSKEY to RRSIG chain of trust, NSEC and NSEC3 denial, on OpenSSL primitives. |
| `zh_iter.h` | The iterative resolver: root hints to TLD to authoritative, with 0x20 case randomization and transaction-id checks on every hop. |
| `zh_onion.h` | Onion circuits over the mesh: hop description and the relay and circuit calls. |
| `zchg_core.h` | Engine: core structures and constants (frames, peers, strands). |
| `zchg_lattice.h` | Engine: the phi-spiral geometry, strand routing and peer latency smoothing. |
| `zchg_transport.h` | Engine: the async transport layer (connection pooling, the HTTP front door). |
| `zchg_ch0.h` | The cluster-peer gossip carrier that rides in a frame header's reserved field. |
| `hdgl_atoms.h` | Library-first symbol encoding for the home to public-host channel (the atom carrier). |
| `hdgl_delta.h` | Shared-state predictive residual encoder. |
| `hdgl_dict_ring.h` | The causal, self-building dictionary ring both ends keep for the residual layer. |
| `hdgl_living.h` | The living lattice (analog-over-digital design, kept as the project's reference line). |
| `hdgl_phimix.h` | The keyed mix of the zchg:// and hdgl:// carrier, built on the substrate alone. |
| `hdgl_residual.h` | The predictive residual layer inside the Tafel wire. |
| `hdgl_step.h` | Bytes as STEP words on the seven-rung ladder. |
| `hdgl_substrate.h` | The HDGL substrate: one register, one axiom (x^2 = x + 1), the operators everything else is built from. |
| `hdgl_tafel.h` | The Tafel core: the grand state and the Phase 6 and Phase 7 wire rules. |
| `hdgl_tunnel.h` | The composed home to public-host transport session. |
| `hdgl_wavecar.h` | The white-noise stealth carrier on Tafel frames, modulated by waves. |
| `hdgl_wire.h` | The Tafel wire discipline for hdgl:// streams (256-byte frames). |

**`src/`: the sinkhole (`zh_*`)**

| File | What it is |
|---|---|
| `zh_core.c` | Lifecycle: reads the environment, starts and ticks every part, runs the gravity updater, drops privileges after binding ports. |
| `zh_worker.c` | A small thread pool for blocking work (upstream lookups, TLS). |
| `zh_util.c` | Small shared helpers (strings, addresses, hashes). |
| `zh_dns.c` | The resolver: UDP and TCP, IPv4 and IPv6, ACL, rate limit, cache, local and DHCP names, blocking, forwarding (UDP, DoT, DoH, hdgl://). |
| `zh_iter.c` | Iterative resolution from the root hints. |
| `zh_dnssec.c` | DNSSEC validation. |
| `zh_tls.c` | Everything that needs OpenSSL: DoT and DoH upstreams (also through onion circuits), the admin HTTPS listener. |
| `zh_lists.c` | The blocklist engine: gravity, wildcard, regex, allow and deny, groups and clients. |
| `zh_sync.c` | Replicates custom lists and DHCP leases between nodes (last writer wins, tombstone deletes). |
| `zh_stats.c` | Counters, 24-hour history, the query log and the top-N tables, with privacy levels. |
| `zh_dhcp.c` | The DHCPv4 server. |
| `zh_dhcp6.c` | The DHCPv6 server (address leases, no prefix delegation). |
| `zh_cluster.c` | Splits a DHCP pool between healthy cluster members (shared by both DHCP servers). |
| `zh_mdns.c` | mDNS discovery of peers. |
| `zh_hdglfwd.c` | DNS forwarded between cluster nodes as authenticated frames (`hdgl://peer`). |
| `zh_tunnel.c` | The TCP tunnel between cluster nodes in coded 256-byte frames, with the transparent gateway and exit roles. |
| `zh_converge.c` | Admits peers by a converged digest instead of an address, with cover frames. |
| `zh_seal.c` | Sealed node links: a keyed stream, no HTTP on the wire. |
| `zh_pipe.c` | The hybrid pipe (`aether/pipe_lib.c`) as an optional node-to-node transport. |
| `zh_onion.c` | The onion engine: layered keyed-mix circuits, client and relay (no OpenSSL, not the Tor network). |
| `zh_onion_node.c` | The daemon side of the onion engine: the relay, derived keys, circuit dialling for upstream connections. |
| `zh_config.c` | The settings registry: every setting, its default and help, reading and writing the env file, applying at once where safe. |
| `zh_presets.c` | Every preset in one table, the foresight rules, availability on this node, blends, and the batch self-test. |
| `zh_recover.c` | The safety net: a changed configuration must prove itself or the last good one is put back. |
| `zh_selftest.c` | `--selftest`: catches a bad config, port conflict or bad cluster secret before the service is relied on. |
| `zh_api.c` | The admin JSON API and the `/admin` page. |
| `zh_web.c` | Generated by `tools/embed.sh` from `web/dashboard.html`: the dashboard as a C byte array. Do not edit. |

**`src/`: the engine and the codecs**

| File | What it is |
|---|---|
| `zchg_main.c` | Entry point: parses the options (`--selftest`, `--onion-key`, and the preset tools `--presets-test`, `--presets-json`, `--presets-gamut`, `--presets-invent`, `--presets-space`), sets up the transport and the sinkhole. |
| `zchg_http.c` | The native HTTP front door (replaces NGINX) that carries the admin pages and cluster frames. |
| `zchg_transport.c` | Peer transport: pooled connections, framed requests. |
| `zchg_frame.c` | The 52-byte frame header, serialization, HMAC signing. |
| `zchg_gossip.c` | Binary gossip for cluster convergence. |
| `zchg_lattice.c` | Phi-spiral geometry and peer latency smoothing. |
| `zchg_fileswap.c` | Strand-addressed distributed file cache. |
| `zchg_ch0.c` | The gossip carrier in the frame header. |
| `zchg_bench.c` | The transport benchmark tool (`make bench`). |
| `hdgl_atoms.c`, `hdgl_delta.c`, `hdgl_dict_ring.c`, `hdgl_living.c`, `hdgl_phimix.c`, `hdgl_residual.c`, `hdgl_step.c`, `hdgl_substrate.c`, `hdgl_tunnel.c`, `hdgl_wavecar.c`, `hdgl_wire.c` | The implementations of the `hdgl_*.h` headers above. |

**`aether/`: the hybrid pipe (libc and libm only)**

| File | What it is |
|---|---|
| `ae4.h`, `ae4.c` | The 4096-bit strand state and the keyed mix built on it (used for all keys and tags). |
| `aether.h`, `aether.c` | The strand algebra: FIRE and WATER steps, the Fibonacci ring, the wave link. |
| `axioms.h`, `axioms.c` | The Tri-Emergent axioms as an exact-integer module in Z[i, phi]. |
| `total.h` | Reduction, division and inversion that are total: zero is a state, never a trap. |
| `z8.h`, `z8.c` | The counterless tunnel (no counter, header or tag). |
| `dna.h`, `dna.c` | The genome: a fixed-size table that learns the traffic's structure. |
| `pipe_auth.h` | Pipe authentication from the keyed mix: session key and 12-byte tags. |
| `pipe_lib.h`, `pipe_lib.c` | The pipe as a library: many peers, long-lived two-way sessions, whole messages in order. |
| `pipe_udp.c` | The pipe over real UDP as a command-line sender and sink. |
| `pipe_attack.c` | An attacker without the key, for testing that the sink survives. |
| `Makefile` | Builds and runs all the aether tests. |
| `ae4_test.c`, `aether_test.c`, `auth_test.c`, `axioms_test.c`, `conf_test.c`, `dna_test.c`, `dna_persist_test.c`, `hybrid_test.c`, `origin_test.c`, `z8_test.c`, `pipe_lib_test.c` | Tests: the mix, the algebra, tags, each axiom, what a listener without the key reads, the genome's cost and its persistence, the hybrid end to end, the origin, the z8 tunnel, and the pipe library over loopback with loss. |
| `pipe_test.sh`, `pipe_attack_test.sh` | Loopback pipe tests: loss, reordering and duplicates; an attacker against a running sink. |

**`tests/`**

| File | What it checks |
|---|---|
| `test_hole.py` | End to end: mock upstream and daemon, blocking and answers. |
| `test_v2.py` | Regex, groups, DoT upstream, HTTPS admin, DHCP, restart persistence, AAAA local, async TCP, the version string. |
| `test_sync.py` | Two-node list sync. |
| `test_dhcp_repl.py`, `test_dhcp6.py` | DHCPv4 lease replication between nodes; DHCPv6 exchange and replication. |
| `test_doh.py` | The DoH forwarding preset against a local mock. |
| `test_cache_live_apply.py` | Switching resolution mode flushes the cache. |
| `test_tunnel.py`, `test_exit.py` | The coded TCP tunnel; the exit through the mesh (in its own network namespace). |
| `test_pipe.py`, `test_pipe_dns.py` | List sync and forwarded DNS over the pipe, with HTTP fallback. |
| `test_iter.c`, `test_dnssec.c`, `test_hdgl_living.c`, `test_onion.c` | Iterative resolution against a fake referral chain; DNSSEC cryptography; the Tafel and living-lattice core; the onion engine on loopback. |
| `test_presets.js` | The dashboard's preset logic (run with node). |
| `test_recover.sh` | The safety net: a bad change is put back, a crash loop is put back, manual restore. |
| `fuzz_dns.py` | Malformed DNS packets at a running daemon; it must survive. |

**`tools/`**

| File | What it does |
|---|---|
| `zh_test_all.sh` | Runs every test in the tree on loopback. |
| `zh_health.sh` | A read-only one-screen health check of a node. |
| `dns_bench.py` | DNS answers per second and latency on loopback. |
| `hdgl_bench.c`, `static_bench.c`, `substrate_check.c`, `pipe_bench.py` | Codec benchmark; wave carrier statistics; the substrate's operators; the live pipe benchmark. |
| `embed.sh` | Turns the dashboard into `src/zh_web.c`. |
| `import-pihole.sh` | Imports adlists, allow and deny entries and local records from Pi-hole. |
| `make_public.sh`, `public_scan.sh`, `public-private-strings.txt` | Builds the sanitized public tree and refuses it if anything private remains. The strings file is never published. |

**`deploy/`, `scripts/`, `web/`, `tri-emergent/`**

| File | What it is |
|---|---|
| `deploy/install.sh` | A build-from-source install script for Debian and Ubuntu (needs a compiler); `install.sh` at the top is the simple installer. |
| `deploy/proxmox-create-lxc.sh` | Run on a Proxmox host: makes a small Debian LXC and installs into it. |
| `deploy/zchg-hole.env.example` | The commented example of `/etc/zchg-hole.env`. |
| `deploy/zchg-hole.service` | The systemd unit (selftest before start, restart on failure, hardening). |
| `scripts/zchg-force-dns.sh` | Optional firewall rules that force LAN DNS to this node and block resolver bypass. |
| `scripts/zchg-gateway.sh` | Makes this node the LAN's gateway for the tunnel and keeps everything else from leaving, IPv4 and IPv6: redirects LAN TCP to the tunnel listener, drops 6in4, 6to4, ISATAP, Teredo, AYIYA and GRE, and blocks or redirects IPv6 (`V6=block`, `stack` or `off`). |
| `scripts/zchg-gravity` | Downloads the adlists named in `adlists.txt`. |
| `web/dashboard.html` | The dashboard's source: one page, no external assets. |
| `web/zchg-logo-light.png`, `web/zchg-logo-dark.png` | The logo for light and dark pages. |
| `tri-emergent/AXIOMS.md`, `NOTES.md`, `split_test.py` | The algebra the hybrid is built on, notes on what is built and open, and a split test of the readings of the collapse operator. |

### DNS benchmark

`python3 tools/dns_bench.py bin/zchg_daemon` measures answers per second and latency for blocked, local, cached and cold names on loopback and checks every answer. On the
measured run (200,000-domain blocklist, 21 MiB resident): 42,000 to 51,000 answers per second with 0 wrong answers, p99 under 210 µs. See [RESULTS.md](RESULTS.md).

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

## License

See [LICENSE](LICENSE).
