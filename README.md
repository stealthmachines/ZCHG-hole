# ZCHG Sinkhole — a proprietary Pi-hole built on ZCHG v0.6 
(ZCHG v0.6 = https://github.com/ZCHGorg/NGINX-HDGL)

A DNS sinkhole / ad-blocking resolver written in pure C that runs **inside** the
ZCHG v0.6 daemon (same select loop, same HTTP front door, same HMAC frames).
One binary, ~11 MB RSS with an 80k-domain list loaded, no PHP, no SQLite, no dnsmasq.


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





##### This LXC Installer Script is also located in the above ZIP, but is referenced here for you or your bot to read:
```
#!/usr/bin/env bash
# proxmox-create-lxc.sh - run ON THE PROXMOX HOST as root. Creates a small Debian 12 LXC and installs the sinkhole.
#   ./proxmox-create-lxc.sh zchg-sinkhole.zip
# Options (environment):
#   IP=192.168.0.77/24 [GW=192.168.0.1]   static address (STRONGLY recommended; default is DHCP).
#                                         Must be on the same subnet as the Proxmox bridge; GW is auto-detected.
#   CTID=<id>  HOSTNAME_CT=zchg-hole  STORAGE=local-lvm  TEMPLATE_STORAGE=local  BRIDGE=vmbr0  VLAN=<tag>
#   DHCP_RANGE=192.168.0.100,192.168.0.200   also run the DHCP server (turn the router's DHCP off first)
#   UPSTREAMS="tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net"
#   NS=1.1.1.1            DNS the container itself uses while installing
#   DESTROY_ON_FAIL=1     remove the half-built container if anything fails (default: keep it for debugging)
#   WAIT_NET=90           seconds to wait for container networking
set -euo pipefail
export LC_ALL=C LANG=C

die() { echo "error: $*" >&2; exit 1; }

ZIP="${1:?usage: $0 zchg-sinkhole.zip}"
[ -f "$ZIP" ] || die "no such file: $ZIP"
command -v pct >/dev/null || die "run this on a Proxmox VE host"
[ "$(id -u)" = 0 ] || die "run as root"

CTID="${CTID:-$(pvesh get /cluster/nextid)}"
HOSTNAME_CT="${HOSTNAME_CT:-zchg-hole}"
STORAGE="${STORAGE:-local-lvm}"; TSTORE="${TEMPLATE_STORAGE:-local}"; BRIDGE="${BRIDGE:-vmbr0}"
WAIT_NET="${WAIT_NET:-90}"

# ---- helpers: pure-bash IPv4 math -------------------------------------------------------------
ip2int() { local IFS=.; set -- $1; echo $(( ($1<<24) + ($2<<16) + ($3<<8) + $4 )); }
same_subnet() {  # same_subnet A.B.C.D  E.F.G.H  PREFIXLEN
  local mask=$(( (0xFFFFFFFF << (32-$3)) & 0xFFFFFFFF ))
  [ $(( $(ip2int "$1") & mask )) -eq $(( $(ip2int "$2") & mask )) ]
}

# ---- refuse to clobber an existing container ---------------------------------------------------
if pct status "$CTID" >/dev/null 2>&1; then
  die "CT $CTID already exists. Remove it first:  pct stop $CTID; pct destroy $CTID   (or set CTID=<other id>)"
fi

# ---- network sanity checks BEFORE creating anything -------------------------------------------
HOST_CIDR=$(ip -4 -o addr show dev "$BRIDGE" 2>/dev/null | awk '{print $4; exit}')
[ -n "$HOST_CIDR" ] || die "bridge '$BRIDGE' has no IPv4 address on this host (set BRIDGE=...)"
HOST_IP="${HOST_CIDR%/*}"; HOST_PFX="${HOST_CIDR#*/}"

NET="name=eth0,bridge=$BRIDGE,firewall=0"
[ -n "${VLAN:-}" ] && NET="$NET,tag=$VLAN"
if [ -n "${IP:-}" ]; then
  [[ "$IP" == */* ]] || die "IP must include a mask, e.g. IP=${HOST_IP%.*}.77/$HOST_PFX"
  IP_ONLY="${IP%/*}"; PFX="${IP#*/}"
  [[ "$IP_ONLY" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "IP '$IP_ONLY' is not a valid IPv4 address"
  if [ -z "${GW:-}" ]; then
    GW=$(ip -4 route show default dev "$BRIDGE" 2>/dev/null | awk '{print $3; exit}')
    [ -n "$GW" ] || GW=$(ip -4 route show default | awk '{print $3; exit}')
    [ -n "$GW" ] && echo "note: auto-detected gateway GW=$GW"
  fi
  if [ -z "${VLAN:-}" ] && ! same_subnet "$IP_ONLY" "$HOST_IP" "$PFX"; then
    die "IP $IP is not on the Proxmox bridge's network ($HOST_CIDR on $BRIDGE). Try IP=${HOST_IP%.*}.77/$PFX  (or set VLAN=<tag> if the CT is meant for another VLAN)"
  fi
  if [ -n "${GW:-}" ] && ! same_subnet "$IP_ONLY" "$GW" "$PFX"; then
    die "GW $GW is not inside $IP"
  fi
  if ping -c1 -W1 "$IP_ONLY" >/dev/null 2>&1; then
    die "$IP_ONLY already answers ping - address is in use. Pick a free one."
  fi
  NET="$NET,ip=$IP${GW:+,gw=$GW}"
else
  NET="$NET,ip=dhcp"
  echo "note: using DHCP for the container; reserve its address on your router, or set IP=/GW="
fi

# ---- template ----------------------------------------------------------------------------------
echo "==> template"
pveam update >/dev/null
TPL=$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | sort -V | tail -1)
[ -n "$TPL" ] || die "no debian-12 template found"
pveam list "$TSTORE" | grep -q "$TPL" || pveam download "$TSTORE" "$TPL"

# ---- failure handling --------------------------------------------------------------------------
CREATED=0
on_fail() {
  rc=$?
  trap - ERR
  echo >&2; echo "!! failed (exit $rc)" >&2
  if [ "$CREATED" = 1 ]; then
    echo "-- container state --" >&2
    pct status "$CTID" >&2 || true
    pct exec "$CTID" -- journalctl -u zchg-hole -n 40 --no-pager >&2 2>/dev/null || true
    if [ "${DESTROY_ON_FAIL:-0}" = 1 ]; then
      echo "removing CT $CTID (DESTROY_ON_FAIL=1)" >&2
      pct stop "$CTID" >/dev/null 2>&1 || true; pct destroy "$CTID" >/dev/null 2>&1 || true
    else
      echo "CT $CTID kept for inspection:  pct enter $CTID   |   pct exec $CTID -- journalctl -u zchg-hole -n 50" >&2
      echo "remove it with:                pct stop $CTID; pct destroy $CTID" >&2
    fi
  fi
  exit "$rc"
}
trap on_fail ERR

# ---- create & start ----------------------------------------------------------------------------
echo "==> creating CT $CTID"
pct create "$CTID" "$TSTORE:vztmpl/$TPL" --hostname "$HOSTNAME_CT" --cores 1 --memory 256 --swap 0 \
  --rootfs "$STORAGE:2" --net0 "$NET" --nameserver "${NS:-1.1.1.1}" --unprivileged 1 --onboot 1 --features nesting=0
CREATED=1
pct start "$CTID"

# ---- wait for network, in stages so a failure says WHICH stage broke ---------------------------
cexec() { pct exec "$CTID" -- "$@"; }
echo -n "==> waiting for network"
stage=addr; deadline=$(( $(date +%s) + WAIT_NET ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  case $stage in
    addr) cexec sh -c "ip -4 -o addr show dev eth0 | grep -q 'inet '" >/dev/null 2>&1 && stage=route ;;
    route) cexec sh -c "ip -4 route show default | grep -q default" >/dev/null 2>&1 && stage=dns ;;
    dns)  cexec getent hosts deb.debian.org >/dev/null 2>&1 && { stage=ok; break; } ;;
  esac
  echo -n .; sleep 2
done
echo
if [ "$stage" != ok ]; then
  echo "!! container network not usable after ${WAIT_NET}s (stuck at stage: $stage)" >&2
  echo "   addr  = eth0 never got an IPv4 address (DHCP not answering / wrong VLAN tag?)" >&2
  echo "   route = no default route (GW missing or wrong)" >&2
  echo "   dns   = routing works but names don't resolve (try NS=<your router> or NS=9.9.9.9)" >&2
  echo "   bridge $BRIDGE is $HOST_CIDR on this host; container net0 is: $NET" >&2
  cexec ip -4 addr show dev eth0 >&2 2>/dev/null || true
  cexec ip -4 route >&2 2>/dev/null || true
  false
fi

# ---- install -----------------------------------------------------------------------------------
echo "==> installing"
pct push "$CTID" "$ZIP" /root/zchg-sinkhole.zip
cexec env LC_ALL=C LANG=C bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unzip >/dev/null && rm -rf /opt/zchg-src && mkdir -p /opt/zchg-src && unzip -qo /root/zchg-sinkhole.zip -d /opt/zchg-src"
cexec env LC_ALL=C LANG=C UPSTREAMS="${UPSTREAMS:-}" DHCP_RANGE="${DHCP_RANGE:-}" \
  sh -c 'd=$(ls -d /opt/zchg-src/*/ | head -1); [ -f "${d}deploy/install.sh" ] || d=/opt/zchg-src/; sh "${d}deploy/install.sh"'
cexec rm -f /root/zchg-sinkhole.zip
trap - ERR

CT_IP=$(cexec sh -c "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null | head -1)
echo; echo "Container $CTID ready at ${CT_IP:-<unknown>}."
echo "Next: set your router's DHCP DNS (or client DNS) to ${CT_IP:-the container address}."
echo "Token:  pct exec $CTID -- cat /var/lib/zchg-hole/admin.token"
```

https://github.com/stealthmachines/ZCHG-hole/

# :shield: ZCHG Sinkhole 0.2

### A Pi-hole replacement in one C binary, built on the ZCHG v0.6 daemon

**DNS** (UDP/TCP, IPv4 + IPv6, DoT/DoH upstreams) · **Blocking** (gravity, wildcard, regex, per-group) · **DHCPv4** · **HTTPS admin UI + API** · **Persistent history** · **Multi-node list sync**

No PHP, no lighttpd, no FTL, no gravity-sync. One daemon, one environment file.

---

## :rocket: Install on Proxmox (LXC)

Unzip once on the Proxmox host (the installer lives in `deploy/`), then run it **on the host as root**:

```bash
unzip zchg-sinkhole.zip
cd NGINX-HDGL-0.6-c/deploy

IP=192.168.0.77/24 ./proxmox-create-lxc.sh ../../zchg-sinkhole.zip
```

It creates a small Debian 12 container (1 core, 256 MB RAM, 2 GB disk), builds and installs the sinkhole inside it, and prints the **dashboard URL, admin token and certificate fingerprint**. Then point your router's DHCP DNS at the container's address.

> :warning: **Use a static address for a DNS server.** `IP=` must be on the same subnet as your Proxmox bridge. The gateway is auto-detected, or set `GW=`. With no `IP=` the container uses DHCP; reserve its address on your router.

### What the installer checks for you

Before it creates anything, `proxmox-create-lxc.sh` verifies that:

- the IP is on the Proxmox bridge's subnet and the gateway is inside it
- nobody else already answers on that IP
- the container ID isn't taken

While waiting for the container's network it reports **which stage** is stuck (address, route or DNS). On failure it prints the container journal and **keeps the container** so you can inspect it (`DESTROY_ON_FAIL=1` removes it instead).

### Options (environment variables)

| Variable | Meaning |
|---|---|
| `IP=192.168.0.77/24` | Static address for the container (strongly recommended) |
| `GW=192.168.0.1` | Gateway (auto-detected if omitted) |
| `DHCP_RANGE=192.168.0.100,192.168.0.200` | Also run the DHCP server. **Turn your router's DHCP off first** |
| `UPSTREAMS="tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net"` | Encrypted upstream resolvers |
| `CTID`, `HOSTNAME_CT`, `STORAGE`, `TEMPLATE_STORAGE`, `BRIDGE`, `VLAN` | Proxmox placement and networking |
| `NS=1.1.1.1` | DNS the container itself uses during install |
| `WAIT_NET=90` | Seconds to wait for container networking |
| `DESTROY_ON_FAIL=1` | Remove the container if the install fails |

### Handy commands

```bash
pct exec <CTID> -- cat /var/lib/zchg-hole/admin.token            # admin token
pct exec <CTID> -- journalctl -u zchg-hole -n 50 --no-pager      # logs live INSIDE the container
```

### Already have a Debian/Ubuntu box or container?

```bash
unzip zchg-sinkhole.zip && cd NGINX-HDGL-0.6-c
sh deploy/install.sh        # optional: UPSTREAMS=... DHCP_RANGE=...
```

---

## :sparkles: Features

| Area | What you get |
|---|---|
| **DNS** | UDP + TCP, dual-stack IPv4/IPv6 listeners, AAAA/PTR local records, ACLs, rate limiting, cache |
| **Upstreams** | Plain, `tcp://`, `tls://ip#name` (DoT), `https://ip/dns-query#name` (DoH). Certificates verified, connections reused |
| **Blocking** | Gravity lists, wildcard/subtree, POSIX ERE regex allow/deny (max 256), per-group rules |
| **Groups** | 8 groups. Client IP/CIDR → group, with per-group blocking on/off, gravity lists on/off and entry scoping |
| **DNSSEC** | *Trusted validating upstream* model: the AD bit is kept only when it arrived over a verified TLS channel, otherwise stripped. **Local validation is not implemented** |
| **DHCP** | DHCPv4 server with pool, reservations and lease hostnames published in DNS |
| **Admin** | HTTPS with auto self-signed cert (or bring your own). Plain HTTP is loopback-only by default |
| **UI** | Dashboard (24 h + 30 d), query log with one-click allow/block, lists, groups/clients, adlists, local DNS, DHCP, system |
| **History** | Last 24 h replayed from `queries.log` after restart; hourly long-term totals (400 days) in `longterm.txt` |
| **Cluster** | Multi-node list sync over the ZCHG gossip layer, a replacement for gravity-sync |
| **Workers** | Threaded: TCP, DoT, DoH and list parsing never block DNS; TCP *clients* are async |

---

## :gear: Configuration

Everything lives in `/etc/zchg-hole.env` (mode 600, generated by the installer). A fully commented template is in `deploy/zchg-hole.env.example`.

**Core**

| Variable | Default | Notes |
|---|---|---|
| `LN_LOCAL_NODE` | *(required)* | This node's LAN address |
| `LN_CLUSTER_SECRET` | *(required)* | HMAC-SHA256 signing key, auto-generated by the installer |
| `LN_HTTP_PORT` | `8080` | Plain-HTTP admin / API / cluster frames |
| `LN_BIND` | all interfaces | Address the admin listeners bind to. The installer sets it to the LAN IP, so **loopback is not served** |
| `ZH_ADMIN_TLS_PORT` | `8443` | HTTPS admin |
| `ZH_ADMIN_PLAIN` | `loopback` | `loopback` · `1` (any client) · `0` (off) |
| `ZH_ADMIN_TOKEN` | generated | Written to `$ZH_DATA_DIR/admin.token` if unset |

**DNS**

| Variable | Default | Notes |
|---|---|---|
| `ZH_DNS_PORT` | `53` | |
| `ZH_UPSTREAMS` | `1.1.1.1,9.9.9.9` | Comma-separated; the fastest (EMA) is preferred |
| `ZH_ALLOW_NETS` | RFC1918 + CGNAT | Who may query |
| `ZH_BLOCK_MODE` | `null` | `null` · `nxdomain` · `ip` (needs `ZH_BLOCK_IP`) |
| `ZH_RATE_LIMIT` | `1000` | Queries per 60 s per client, `0` = off |
| `ZH_PRIVACY` | `0` | `0` full · `1` mask clients · `2` hide domains · `3` counters only |
| `ZH_CACHE_SIZE` | `16384` | |
| `ZH_GRAVITY_INTERVAL_H` | `168` | Auto-update interval, `0` = never |

**DHCP, cluster and extras**

```ini
# DHCP (run exactly one DHCP server on the network)
ZH_DHCP=1
ZH_DHCP_RANGE=192.168.0.100,192.168.0.200
ZH_DHCP_ROUTER=192.168.0.1

# Second node (replaces gravity-sync)
ZH_PEERS=192.168.0.3
ZH_SYNC_INTERVAL=300

# Misc
ZH_WORKERS=4
ZH_DOMAIN=lan
```

**Data** lives in `/var/lib/zchg-hole`: `adlists.txt`, `custom.tsv`, `groups.conf`, `local.hosts`, `forward.conf`, `dhcp.static`, `dhcp.leases`, `queries.log`, `longterm.txt`, `tls/`, `admin.token`.

### Migrating from Pi-hole

```bash
/opt/zchg-hole/import-pihole.sh
```

Regex entries import as regex. Edit the script's type 2/3 output into `custom.tsv` `F` lines, or re-add them in the UI.

---

## :building_construction: The ZCHG v0.6 core

The sinkhole rides on the **ZCHG v0.6 pure-C daemon**, a standalone replacement for NGINX-style distributed proxies:

- **Native `zchg://` protocol**: absolute-form request scheme with self-describing endpoint discovery
- **Strand-addressed routing**: phi-spiral geometry for deterministic request mapping
- **Binary gossip**: ~16-byte cluster convergence messages, 30 s interval, dead-peer eviction
- **Distributed fileswap**: strand-based file caching with LRU eviction (60 s cycles)
- **HMAC-SHA256** frame signing with replay protection

### Endpoints

| Endpoint | Purpose |
|---|---|
| `/health` (`/healthz`) | Liveness probe |
| `/protocol` · `/.well-known/ZCHG` | Self-describing capability advertisement |
| `/metrics` | Live statistics |
| `/node_info` | Cluster topology |
| `/strand_map` | Authority mapping |
| `/serve/*` | Files from the fileswap root |
| `POST /frame` | Binary frame upload |
| `POST /gossip` | Cluster update ingestion |
| `/admin` · `/api/ping` | Sinkhole dashboard (public) and API liveness check |

### Source layout

```text
├── include/   zchg_core.h · zchg_transport.h · zchg_lattice.h · zchg_hole.h
├── src/
│   ├── zchg_*.c   main, lattice (routing), frame (HMAC), http, transport, gossip, fileswap, bench
│   └── zh_*.c     sinkhole: core, dns, lists, api, tls, dhcp, stats, sync, worker, util
├── deploy/    install.sh · proxmox-create-lxc.sh · zchg-hole.service · zchg-hole.env.example
├── scripts/   zchg-gravity          (list updater)
├── tools/     import-pihole.sh · embed.sh
├── web/       dashboard.html
└── tests/     test_hole.py · test_v2.py · test_sync.py · fuzz_dns.py
```

### Build and run by hand

```bash
make build                      # needs gcc/clang + OpenSSL dev headers (libssl-dev)
export LN_LOCAL_NODE=127.0.0.1
export LN_CLUSTER_SECRET=my-secret-key
./bin/zchg_daemon
```

`make bench`, `make debug` and `make clean` are also available. The fileswap root (`/opt/zchg_swap`) and size cap (7 GB) are compile-time constants in `include/zchg_core.h`.

### Performance (design targets, not guarantees)

| Metric | Target |
|---|---|
| Throughput | 200K+ req/s |
| Latency P99 | < 1 ms |
| Memory (10K conns) | < 10 MB |
| Connection reuse | 96%+ |
| Startup | < 100 ms |

Measure on your own hardware with `./bin/zchg_bench <host> <port> <seconds> <concurrency>`.

---

## :test_tube: Tests

```bash
make test-hole      # needs python3-dnspython and openssl
```

All suites pass, also under ASan/UBSan, plus 30k fuzzed packets.

---

## :construction: Honest status

[details="Not verified on real hardware"]
- The Proxmox script (`pct`) and the systemd start have not been run end to end on a live host since the latest installer rewrite
- IPv6 on a live socket (the test sandbox has no IPv6)
- DoH (code written, tested only for DoT)
- DHCP with real broadcast clients (tested via unicast to the server)
[/details]

[details="Not built"]
- Local DNSSEC validation
- DHCPv6 and DHCP failover
- Per-group adlists (gravity is on/off per group)
- Group and DHCP-reservation sync between nodes
- Editing upstream/DHCP settings in the UI (use the environment file)
[/details]

> :information_source: A second DHCP server on the network will conflict. Run exactly one.

---

## :page_facing_up: License

NGINX-derived files retain their original licensing. All diverging files are property of ZCHG.org. See `LICENSE` and the [legal notice](https://zchg.org/t/legal-notice-copyright-applicable-ip-and-licensing-read-me/440).
