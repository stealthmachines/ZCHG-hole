# ZCHG Sinkhole — a proprietary Pi-hole built on ZCHG v0.6 
(ZCHG v0.6 = https://github.com/ZCHGorg/NGINX-HDGL)

A DNS sinkhole / ad-blocking resolver written in pure C that runs **inside** the
ZCHG v0.6 daemon (same select loop, same HTTP front door, same HMAC frames).
One binary, ~11 MB RSS with an 80k-domain list loaded, no PHP, no SQLite, no dnsmasq.

## What replaces what

| Pi-hole piece | Here | Where |
|---|---|---|
| pihole-FTL / dnsmasq (resolver, cache, forwarder) | UDP+TCP resolver, strand-sharded 4-way cache, async forwarder | `src/zh_dns.c` |
| gravity.db + `pihole -g` | 64-bit phi-tau hash sets sharded over the 8 strands; `scripts/zchg-gravity` downloads | `src/zh_lists.c`, `scripts/zchg-gravity` |
| lighttpd + PHP admin | JSON API + single-file dashboard on the ZCHG HTTP front door | `src/zh_api.c`, `web/dashboard.html` |
| FTL query log / long-term DB | RAM ring (4096), optional rotating `queries.log`, 24 h history, top-N tables | `src/zh_stats.c` |
| gravity-sync / Orbital Sync | HMAC-signed FILESWAP frames, last-writer-wins + tombstones | `src/zh_sync.c` |
| `pihole -w/-b`, custom DNS, conditional forwarding | API + `custom.tsv`, `local.hosts`, `forward.conf` | `zh_lists.c` |

Pi-hole features reproduced: gravity blocking (hosts, plain, `||d^`, `address=/d/`), allow/deny lists
with wildcard option, null/NXDOMAIN/custom-IP blocking, **CNAME-chain inspection** (cloaking defence),
local DNS records + automatic PTR, bogus-priv + non-FQDN never leaked upstream, Firefox DoH canary,
temporary disable (timed), per-client rate limit, privacy levels 0-3, query log, top domains/clients,
conditional forwarding, cache with negative caching, scheduled list updates, multi-node sync.

Extras Pi-hole does not have: client ACL on by default (private ranges only), random-source-port +
random-txid + question matching on upstream replies, upstream ranking by RTT EMA (`zchg_ema_update`)
with failover, privilege drop after bind, constant-time token compare + auth-failure throttle.

## Build & run

    make build          # needs gcc, libssl-dev (make test-hole also needs python3-dnspython)
    export LN_LOCAL_NODE=192.168.1.2 LN_CLUSTER_SECRET=$(openssl rand -hex 24)
    export LN_BIND=192.168.1.2 ZH_DNS_PORT=5353 ZH_DATA_DIR=./zh-data
    ./bin/zchg_daemon        # first start fetches lists; admin token is written to $ZH_DATA_DIR/admin.token
    dig @192.168.1.2 -p 5353 doubleclick.net
    open http://192.168.1.2:8080/admin

Production: `sudo make install-hole`, edit `/etc/zchg-hole.env` (template in `deploy/`), then
`systemctl enable --now zchg-hole`. The unit grants only `CAP_NET_BIND_SERVICE`, so port 53 works without root.
Point your router's DHCP DNS at the node.

## Migrating from Pi-hole

    tools/import-pihole.sh /etc/pihole /var/lib/zchg-hole

Imports enabled adlists, exact allow/deny entries and `custom.list`. **Regex entries are not supported**; the
script prints them so you can convert them to wildcard (`*.example.com`) entries.

## Configuration

See `deploy/zchg-hole.env.example`. All settings are environment variables; `SIGHUP` reloads `local.hosts`,
`forward.conf` and the gravity lists.

Files in `ZH_DATA_DIR`: `adlists.txt` (URLs), `lists/*.list` (downloaded), `custom.tsv` (allow/deny, synced),
`local.hosts` (`ip name [name...]`), `forward.conf` (`zone ip[:port]`, e.g. `lan 192.168.1.1`), `queries.log`,
`admin.token`.

## API (all `/api/*` except `ping` need `X-ZH-Token` or `Authorization: Bearer`)

    GET  /api/summary /history /queries?limit=&status=&client=&domain= /top?kind=domains|blocked|clients&n=
         /lists /upstreams /peers /gravity /cache /lookup?domain= /config
    POST /api/lists            list=deny|allow&domain=&wildcard=1&comment=
         /api/lists/delete     list=&domain=
         /api/blocking         enabled=0|1&minutes=N
         /api/gravity/update | /api/gravity/reload | /api/cache/flush | /api/sync/push

## Cluster sync

Set `ZH_PEERS=<other node ip>` on each node (use the same `LN_CLUSTER_SECRET`). Custom allow/deny entries replicate
within ~2 s of a change and fully every `ZH_SYNC_INTERVAL` s. Gravity lists are fetched independently per node.
Keep clocks NTP-synced. Each node should reach the others' `LN_HTTP_PORT`.

## Tests

    make test-hole                       # 40 end-to-end checks + two-node sync
    python3 tests/fuzz_dns.py <dns-port> # malformed-packet fuzzing (run the daemon under ASan for best value)

Verified in development: all tests pass, zero ASan/UBSan findings across the suite and 30,000 fuzzed packets.

## Known limitations (read before replacing a Pi-hole)

- **Not implemented:** DHCP server, DNSSEC validation, DoT/DoH upstreams, regex blocking, per-client/group
  policies, IPv6 listening/upstreams (the ZCHG core is IPv4-only), long-term (>24 h) history that survives restart.
- **Single-threaded.** Reloading a ~1M-domain list blocks DNS for a few hundred ms. A TCP *cache miss* blocks up to
  1.5 s per upstream (UDP misses are fully async). Home-LAN scale only; measured >200k qps on the blocked/cached
  path on loopback in a sandbox, which is not a promise for your hardware.
- Hash-based lists cannot be enumerated or exported, and have a ~1e-13 false-positive chance per lookup at 1M entries.
- The admin API is plain HTTP with a bearer token. Bind it to a LAN address (`LN_BIND`), and put TLS in front
  (reverse proxy / Tailscale) if the network is untrusted.
- The upstream ZCHG v0.6 front door has an 8 KB request buffer, so API bodies are small form posts; bulk
  list import goes through `adlists.txt`, not the API.
- The `phi-tau` strand hash is used as a well-distributed sharding hash (measured 12.3-12.9 % per strand on an
  80k-domain list). It provides no security property; list contents are not secret.
