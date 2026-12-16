/*
 * zh_config.c - settings registry backing the dashboard's Settings tab.
 *
 * Every environment variable load_config() (zh_core.c), zh_dhcp.c, zh_tls.c
 * and zh_tunnel.c read is listed here exactly once, with enough metadata to
 * drive a generic editor: which category it belongs to, its kind (so the
 * dashboard can render a toggle vs. a text field), whether it's a secret
 * (masked in API responses, never echoed back), and whether changing it can
 * be applied to the running daemon immediately or needs a restart (anything
 * that would mean tearing down a bound socket, TLS material, the cluster
 * identity, the data directory, the worker pool, or the privilege-drop user).
 *
 * This module owns three things beyond the schema itself: reading ZH_ENV_FILE
 * at startup (so the daemon's own config file works even when nothing outside
 * it - like systemd's EnvironmentFile= - has already loaded it into the
 * process environment), persisting an edited setting back to that file, and
 * applying the live-appliable subset directly into ZH's running state.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zh_config.h"
#include "zh_dnssec.h"

#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef enum { ZHC_STR = 0, ZHC_INT = 1, ZHC_BOOL = 2 } zhc_kind_t;

typedef struct {
    const char *key;
    const char *category;
    zhc_kind_t  kind;
    const char *def;       /* matches load_config()'s own default exactly */
    int         restart;   /* 1 = needs `systemctl restart` to take effect */
    int         secret;    /* 1 = masked in GET /api/config, never echoed */
    const char *help;
} zhc_field_t;

static const zhc_field_t FIELDS[] = {
    /* ---- Cluster identity -------------------------------------------------- */
    { "LN_LOCAL_NODE",     "Cluster", ZHC_STR,  "",             1, 0,
      "This node's own address in the cluster lattice (required). IPv4 or IPv6." },
    { "LN_CLUSTER_SECRET", "Cluster", ZHC_STR,  "",             1, 1,
      "Shared secret HMAC-authenticating every cluster frame (required, keep it out of logs)." },
    { "LN_HTTP_PORT",      "Cluster", ZHC_INT,  "8080",        1, 0,
      "TCP port the cluster frame transport (gossip/sync/tunnel/HDGL-forward) listens on." },
    { "LN_BIND",           "Cluster", ZHC_STR,  "",             1, 0,
      "Local address the cluster frame transport and the admin port bind to: an IPv4 or an IPv6 address, or empty for both (one IPv6 dual-stack socket). An IPv4 address means IPv4 only." },
    { "LN_SIMULATION",     "Cluster", ZHC_BOOL, "0",            1, 0,
      "Base transport simulation mode - leave off outside development." },
    { "ZH_PEERS",          "Cluster", ZHC_STR,  "",             1, 0,
      "Comma-separated sibling node addresses (IPv4 or IPv6) for gossip, list sync, the tunnel, and HDGL DNS-forwarding. List an IPv6 peer on every node that should reach it: gossip carries 32-bit addresses and cannot introduce one." },
    { "ZH_PEER_PORT",      "Cluster", ZHC_INT,  "8080",        1, 0,
      "Port used to reach ZH_PEERS (defaults to LN_HTTP_PORT)." },
    { "ZH_SYNC_INTERVAL",  "Cluster", ZHC_INT,  "300",          0, 0,
      "Seconds between automatic list-sync pushes to peers." },

    /* ---- Network / DNS ------------------------------------------------------ */
    { "ZH_HOSTNAME",       "Network", ZHC_STR,  "zchg.hole",    0, 0,
      "Hostname this resolver answers for itself." },
    { "ZH_DOMAIN",         "Network", ZHC_STR,  "lan",          0, 0,
      "Local domain used for DHCP client hostnames." },
    { "ZH_DNS_PORT",       "Network", ZHC_INT,  "53",           1, 0,
      "UDP/TCP port the DNS resolver listens on." },
    { "ZH_DNS_BIND",       "Network", ZHC_STR,  "0.0.0.0",      1, 0,
      "IPv4 address the resolver listens on ('off' or empty disables IPv4)." },
    { "ZH_DNS_BIND6",      "Network", ZHC_STR,  "::",           1, 0,
      "IPv6 address the resolver listens on ('off' or empty disables IPv6)." },
    { "ZH_OPEN",           "Network", ZHC_BOOL, "0",            0, 0,
      "Answer any client, not just RFC1918/ACL-allowed ones. Do not expose to the open internet." },
    { "ZH_ALLOW_NETS",     "Network", ZHC_STR,
      "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10",
      0, 0, "CIDRs allowed to query this resolver." },
    { "ZH_RATE_LIMIT",     "Network", ZHC_INT,  "1000",         0, 0,
      "Max queries per client per 60s (0 disables the limit)." },
    { "ZH_AAAA",           "Network", ZHC_BOOL, "1",            0, 0,
      "Answer AAAA (IPv6 address) questions. Off: every AAAA question gets an empty answer, so clients use IPv4 only; for a gateway whose exit carries IPv4 only. Local records still answer." },
    { "ZH_PRIVACY",        "Network", ZHC_INT,  "0",            0, 0,
      "Query-log redaction: 0 full, 1 hide client IP, 2 hide domain, 3 no log at all." },
    { "ZH_QUERY_LOG",      "Network", ZHC_BOOL, "1",            0, 0,
      "Persist the query-log ring to disk so it survives a restart." },

    /* ---- Upstreams ----------------------------------------------------------- */
    { "ZH_UPSTREAMS",      "Upstreams", ZHC_STR, "1.1.1.1,9.9.9.9", 0, 0,
      "Comma-separated upstream resolvers: plain IP (UDP), tcp://ip, tls://ip#name, "
      "https://ip/path#name, or hdgl://peer-ip to forward over the cluster carrier." },
    { "ZH_ITERATIVE",      "Upstreams", ZHC_BOOL, "",           0, 0,
      "Force root-hints iterative resolution on (1) or off (0); unset auto-enables it only when ZH_UPSTREAMS is empty." },
    { "ZH_DNSSEC",         "Upstreams", ZHC_BOOL, "0",          0, 0,
      "Validate DNSSEC locally for iterative queries whose client set the DO bit." },
    { "ZH_DNSSEC_TA",      "Upstreams", ZHC_STR,  "",           0, 0,
      "Override DNSSEC root trust anchor (defaults to the built-in root KSK)." },
    { "ZH_HDGL_UPSTREAM",  "Upstreams", ZHC_BOOL, "0",          0, 0,
      "Answer inbound HDGL-forwarded DNS requests from cluster peers, resolving on their behalf." },

    /* ---- Blocking ------------------------------------------------------------ */
    { "ZH_BLOCK_MODE",     "Blocking", ZHC_STR, "null",         0, 0,
      "How blocked queries are answered: null, nxdomain, or ip." },
    { "ZH_BLOCK_IP",       "Blocking", ZHC_STR, "0.0.0.0",      0, 0,
      "IPv4 returned for blocked A queries when ZH_BLOCK_MODE=ip." },
    { "ZH_BLOCK_IP6",      "Blocking", ZHC_STR, "",             0, 0,
      "IPv6 returned for blocked AAAA queries when ZH_BLOCK_MODE=ip (optional)." },
    { "ZH_GRAVITY_INTERVAL_H", "Blocking", ZHC_INT, "168",      0, 0,
      "Hours between automatic gravity (blocklist) updates." },
    { "ZH_GRAVITY_SCRIPT", "Blocking", ZHC_STR, "./scripts/zchg-gravity", 0, 0,
      "Script run to refresh gravity lists." },

    /* ---- Cache ----------------------------------------------------------------- */
    { "ZH_CACHE_SIZE",     "Cache", ZHC_INT, "16384",           1, 0,
      "Maximum cached answers - a fixed-size table allocated at startup." },
    { "ZH_CACHE_MIN_TTL",  "Cache", ZHC_INT, "0",               0, 0,
      "Floor applied to cached TTLs, in seconds." },
    { "ZH_CACHE_MAX_TTL",  "Cache", ZHC_INT, "86400",           0, 0,
      "Ceiling applied to cached TTLs, in seconds." },

    /* ---- Admin ------------------------------------------------------------------ */
    { "ZH_ADMIN_TOKEN",    "Admin", ZHC_STR, "",                0, 1,
      "Bearer token for this API/dashboard (auto-generated and saved on first run if unset)." },
    { "ZH_ADMIN_TLS_PORT", "Admin", ZHC_INT, "8443",            1, 0,
      "HTTPS port for the admin API/dashboard (0 disables it)." },
    { "ZH_ADMIN_PLAIN",    "Admin", ZHC_STR, "loopback",        0, 0,
      "Plain-HTTP admin access: 0 off, 1 any client, loopback (default) loopback only." },
    { "ZH_TLS_CERT",       "Admin", ZHC_STR, "",                1, 0,
      "Admin TLS certificate path (self-signed cert auto-generated if unset)." },
    { "ZH_TLS_KEY",        "Admin", ZHC_STR, "",                1, 0,
      "Admin TLS private key path." },
    { "ZH_TLS_CA_FILE",    "Admin", ZHC_STR, "",                1, 0,
      "CA bundle used to verify DoT/DoH upstream certificates (system trust store if unset)." },

    /* ---- DHCP --------------------------------------------------------------------- */
    { "ZH_DHCP",            "DHCP", ZHC_BOOL, "0",              1, 0,
      "Enable the built-in DHCPv4 server." },
    { "ZH_DHCP_IFACE",      "DHCP", ZHC_STR,  "",               1, 0,
      "Interface the DHCP server binds/broadcasts on (optional)." },
    { "ZH_DHCP_RANGE",      "DHCP", ZHC_STR,  "",               1, 0,
      "Lease pool, as first,last - e.g. 192.168.1.100,192.168.1.200 (required when ZH_DHCP=1)." },
    { "ZH_DHCP_ROUTER",     "DHCP", ZHC_STR,  "0.0.0.0",        1, 0,
      "Default gateway handed to DHCP clients." },
    { "ZH_DHCP_NETMASK",    "DHCP", ZHC_STR,  "255.255.255.0",  1, 0,
      "Subnet mask handed to DHCP clients." },
    { "ZH_DHCP_DNS",        "DHCP", ZHC_STR,  "",               1, 0,
      "DNS server option handed to DHCP clients (defaults to this node)." },
    { "ZH_DHCP_DOMAIN",     "DHCP", ZHC_STR,  "",               1, 0,
      "Domain search option handed to DHCP clients (defaults to ZH_DOMAIN)." },
    { "ZH_DHCP_LEASE_H",    "DHCP", ZHC_INT,  "24",             1, 0,
      "Lease lifetime, in hours." },
    { "ZH_DHCP_PORT",       "DHCP", ZHC_INT,  "67",             1, 0,
      "DHCP server UDP port (change only for testing)." },
    { "ZH_DHCP_CLIENT_PORT","DHCP", ZHC_INT,  "68",             1, 0,
      "DHCP client UDP port (change only for testing)." },

    /* ---- DHCPv6 - mirrors DHCPv4 1:1 (stateful IA_NA; no Prefix Delegation) --------- */
    { "ZH_DHCP6",            "DHCPv6", ZHC_BOOL, "0",             1, 0,
      "Enable the built-in DHCPv6 server." },
    { "ZH_DHCP6_IFACE",      "DHCPv6", ZHC_STR,  "",              1, 0,
      "Interface to bind and join the ff02::1:2 multicast group on (required when ZH_DHCP6=1)." },
    { "ZH_DHCP6_RANGE",      "DHCPv6", ZHC_STR,  "",              1, 0,
      "Lease pool within one /64, as first,last - e.g. fd00::100,fd00::200 (required when ZH_DHCP6=1)." },
    { "ZH_DHCP6_DNS",        "DHCPv6", ZHC_STR,  "",              1, 0,
      "DNS server option handed to DHCPv6 clients (defaults to this node's IPv6 address)." },
    { "ZH_DHCP6_DOMAIN",     "DHCPv6", ZHC_STR,  "",              1, 0,
      "Domain search option handed to DHCPv6 clients (defaults to ZH_DOMAIN)." },
    { "ZH_DHCP6_LEASE_H",    "DHCPv6", ZHC_INT,  "24",            1, 0,
      "Lease lifetime, in hours." },
    { "ZH_DHCP6_PORT",       "DHCPv6", ZHC_INT,  "547",           1, 0,
      "DHCPv6 server UDP port (change only for testing)." },
    { "ZH_DHCP6_CLIENT_PORT","DHCPv6", ZHC_INT,  "546",           1, 0,
      "DHCPv6 client UDP port (change only for testing)." },

    /* ---- Tunnel ------------------------------------------------------------------ */
    /* ---- Pipe -------------------------------------------------------------------- */
    { "ZH_PIPE",           "Pipe", ZHC_BOOL, "0",             1, 0,
      "Carry cluster frames (forwarded DNS, tunnel, sync, leases, gossip) to peers on the hybrid pipe (UDP, authenticated and encrypted with a key derived from the cluster secret). Peers with no pipe session keep using HTTP." },
    { "ZH_PIPE_CODEC",     "Pipe", ZHC_STR,  "hybrid",        0, 0,
      "The wire codec this node sends pipe frames with: hybrid (genome and dense steps, fewest bytes), plain (encrypted bytes, no coding), spiral8 (bytes as Spiral8 dense step frames) or wave (the aether wave link, bytes shaped as waves). The receiving end needs no setting." },
    { "ZH_PIPE_PORT",      "Pipe", ZHC_INT,  "0",             1, 0,
      "UDP port of the pipe on every node (0 = the cluster's peer port number)." },
    { "ZH_PIPE_DIR",       "Pipe", ZHC_STR,  "",              1, 0,
      "Directory where the pipe keeps its learned genomes between restarts (empty = memory only)." },
    { "ZH_PIPE_PEERS",     "Pipe", ZHC_STR,  "",              1, 0,
      "Addresses (comma separated) the pipe accepts sessions from but never starts one toward: a node behind NAT, as the public address you see it at. Its frames still need its own address in ZH_TUNNEL_NAT_PEERS." },
    { "ZH_PIPE_BIND",      "Pipe", ZHC_STR,  "",              1, 0,
      "Address the pipe's UDP socket binds to (empty = this node's own address)." },

    { "ZH_TUNNEL",         "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Enable the TCP-over-cluster tunnel." },
    { "ZH_TUNNEL_LISTEN",  "Tunnel", ZHC_STR,  "",              1, 0,
      "Local address:port the tunnel accepts connections on (the \"home\" side)." },
    { "ZH_TUNNEL_TRANSPARENT", "Tunnel", ZHC_BOOL, "0",         1, 0,
      "Home node as the LAN's gateway: the firewall REDIRECTs every TCP connection to ZH_TUNNEL_LISTEN, its real destination is carried through the tunnel and dialed from the exit node, and only addresses this sinkhole answered for are opened." },
    { "ZH_TUNNEL_V6",      "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Gateway for IPv6 too: the tunnel also listens on [::] at the ZH_TUNNEL_LISTEN port, and the firewall redirects IPv6 TCP to it (zchg-gateway.sh with V6=stack). Only AAAA answers this sinkhole gave out are carried; the exit dials public IPv6 addresses only. Off: IPv6 from the LAN is blocked (zchg-gateway.sh V6=block)." },
    { "ZH_CONVERGE",       "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Admit cluster peers by a converged state (a digest each node folds toward its peers, locked within Hamming 3), not by the address a frame comes from." },
    { "ZH_CONCEAL",        "Tunnel", ZHC_BOOL, "0",             1, 0,
      "With ZH_CONVERGE: send the digest frame every ZH_CONCEAL_MS (250 ms) at one size (ZH_CONCEAL_BYTES, 1024) filled with keyed noise, so the link is never quiet on the wire." },
    { "ZH_ONION",          "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Run this node as an onion relay (layered keyed-mix circuits for your own mesh; not the Tor network). The relay key is derived from LN_CLUSTER_SECRET and this node's address unless you set ZH_ONION_KEY." },
    { "ZH_ONION_HOPS",     "Tunnel", ZHC_INT,  "0",             1, 0,
      "Send this node's upstream DoT/DoH connections through a circuit of this many mesh peers (1 to 3; the last is the exit, the tunnel peer when there is one) instead of dialling the provider directly. Each peer must run the relay (ZH_ONION=1). If no circuit can be built the query fails; it never goes out directly. 0 = off." },
    { "ZH_ONION_PORT",     "Tunnel", ZHC_INT,  "9950",          1, 0,
      "TCP port of the onion relay." },
    { "ZH_ONION_KEY",      "Tunnel", ZHC_STR,  "",              1, 1,
      "Optional: this relay's own secret, 64 hex characters (zchg_daemon --onion-key makes one). Leave empty to use the key derived from the cluster secret; a typed key means clients that share only the cluster secret cannot build circuits through this node." },
    { "ZH_SEAL",           "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Seal the links between nodes: connections go to ZH_SEAL_PORT as a keyed stream with no HTTP on the wire (needs ZH_SEAL_PORT on both ends)." },
    { "ZH_SEAL_PORT",      "Tunnel", ZHC_INT,  "0",             1, 0,
      "TCP port a node listens on for sealed links from its peers (and dials on theirs)." },
    { "ZH_TUNNEL_EXIT",    "Tunnel", ZHC_BOOL, "0",             1, 0,
      "Exit node: dial only public addresses for tunnelled connections (never loopback, private or link-local)." },
    { "ZH_TUNNEL_PEER",    "Tunnel", ZHC_STR,  "",               1, 0,
      "Cluster peer IP the tunnel connects through (the \"public host\")." },
    { "ZH_TUNNEL_DEST",    "Tunnel", ZHC_STR,  "",               1, 0,
      "Destination address:port the peer dials for each tunneled connection." },

    /* ---- System ------------------------------------------------------------------ */
    { "ZH_DATA_DIR",       "System", ZHC_STR, "/var/lib/zchg-hole", 1, 0,
      "Directory for lists, leases, query log, and sync state." },
    { "ZH_WORKERS",        "System", ZHC_INT, "64",             1, 0,
      "Worker thread pool size for blocking upstream I/O (TCP/DoT/DoH/HDGL-forward)." },
    { "ZH_RUN_USER",       "System", ZHC_STR, "",                1, 0,
      "Unprivileged user to drop to after binding privileged sockets (recommended when run as root)." },
};
#define NFIELDS ((int)(sizeof(FIELDS) / sizeof(FIELDS[0])))

static const zhc_field_t *find_field(const char *key) {
    for (int i = 0; i < NFIELDS; i++)
        if (strcmp(FIELDS[i].key, key) == 0) return &FIELDS[i];
    return NULL;
}

static const char *env_path(void) {
    static char buf[300];
    const char *v = getenv("ZH_ENV_FILE");
    snprintf(buf, sizeof(buf), "%s", (v && *v) ? v : "/etc/zchg-hole.env");
    return buf;
}

/* ---- startup: load the env file into the process environment, without
 * clobbering anything already set (systemd's own EnvironmentFile=, or a real
 * shell export, always wins over our copy of the same file). ---------------- */
void zh_config_load_env_file(void) {
    FILE *f = fopen(env_path(), "r");
    if (!f) return;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\0') continue;
        if (strncmp(p, "export ", 7) == 0) p += 7;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = p, *val = eq + 1;
        size_t kl = strlen(key);
        while (kl && (key[kl - 1] == ' ' || key[kl - 1] == '\t')) key[--kl] = '\0';
        size_t vl = strlen(val);
        while (vl && (val[vl - 1] == '\n' || val[vl - 1] == '\r')) val[--vl] = '\0';
        if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') || (val[0] == '\'' && val[vl - 1] == '\''))) {
            val[vl - 1] = '\0';
            val++;
        }
        if (*key) setenv(key, val, 0);
    }
    fclose(f);
}

/* ---- persistence: rewrite ZH_ENV_FILE with this one key replaced (or
 * appended), preserving every other line verbatim including comments. ------- */
static void persist_kv(const char *key, const char *value) {
    const char *path = env_path();
    zh_sb_t out;
    zh_sb_init(&out);
    size_t klen = strlen(key);
    int replaced = 0;

    FILE *f = fopen(path, "r");
    if (f) {
        char line[2048];
        while (fgets(line, sizeof(line), f)) {
            size_t l = strlen(line);
            if (l && line[l - 1] == '\n') line[--l] = '\0';
            if (!replaced && strncmp(line, key, klen) == 0 &&
                (line[klen] == '=' || (strncmp(line, "export ", 7) == 0 && strncmp(line + 7, key, klen) == 0))) {
                zh_sb_printf(&out, "%s=%s\n", key, value);
                replaced = 1;
            } else {
                zh_sb_printf(&out, "%s\n", line);
            }
        }
        fclose(f);
    }
    if (!replaced) zh_sb_printf(&out, "%s=%s\n", key, value);

    /* Overwrite the existing file's own contents in place rather than the
     * usual safe write-to-.tmp-then-rename(2) pattern. That pattern needs
     * write+execute on the DIRECTORY holding the file (to create the .tmp
     * entry and then atomically swap it in) - but under this daemon's own
     * systemd hardening (ProtectSystem=strict in zchg-hole.service), only
     * this one file is carved out as writable via ReadWritePaths=, not the
     * directory it lives in (which would mean trusting the service with
     * write access to all of /etc, a much bigger hole than this one
     * settings file needs). A single-file ReadWritePaths= bind-mount makes
     * the FILE's own content writable without making its directory entry
     * writable, so open-existing + ftruncate + write (never creating or
     * renaming a directory entry) is what actually works there - this
     * previously silently failed every time under a real systemd-managed
     * install (caught by testing against the live systemd unit, something
     * nothing in this project's test suite does, since every test here
     * runs the daemon as a bare subprocess with no sandboxing applied).
     * The real cost paid for that compatibility: no more atomic swap, so a
     * crash mid-write can leave a truncated/partial file. Accepted here -
     * the worst case on the next boot is exactly the "didn't persist"
     * failure this is fixing, not a new one, and every setting here also
     * still applies live for the current run regardless of what's on disk. */
    int fd = open(path, O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) {
        int ok = ftruncate(fd, 0) == 0 &&
                 (out.len == 0 || write(fd, out.p, out.len) == (ssize_t)out.len);
        if (ok) fsync(fd);
        close(fd);
        if (!ok)
            fprintf(stderr, "[ZH] could not write %s (%s) - this change persists only for the current run\n",
                    path, strerror(errno));
    } else {
        fprintf(stderr, "[ZH] could not write %s (%s) - this change persists only for the current run\n",
                path, strerror(errno));
    }
    zh_sb_free(&out);
}

/* ---- live apply: the subset of fields safe to change without rebinding a
 * socket, re-reading TLS material, or re-deriving cluster/privilege state.
 * Everything not handled here is restart_required=1 in the table above, so
 * this function is only ever reached for fields it knows how to apply. ----- */
/* Recomputes ZH.iter_mode / ZH.dnssec_enabled from current env, exactly
 * mirroring load_config()'s startup logic - shared by the ZH_ITERATIVE,
 * ZH_DNSSEC and ZH_DNSSEC_TA live-apply handlers below, since any of the
 * three can change what the other two should resolve to. Root hints are a
 * compiled-in constant table (zh_iter.c) and zh_dnssec_init() is cheap and
 * idempotent (it just re-populates static buffers from current env), so
 * none of this needs a bound socket, a privileged port, or anything else
 * that would require tearing the daemon down - that's what makes these
 * three safe to flip live instead of flagging restart=1. */
static void recompute_iter_dnssec(void) {
    const char *iter_env = getenv("ZH_ITERATIVE");
    ZH.iter_mode = (iter_env && *iter_env) ? (atoi(iter_env) != 0) : (ZH.up_count == 0);
    const char *dnssec_env = getenv("ZH_DNSSEC");
    int want_dnssec = ZH.iter_mode && dnssec_env && *dnssec_env && atoi(dnssec_env) != 0;
    if (want_dnssec && !ZH.dnssec_enabled) zh_dnssec_init();   /* turning on (or re-turning-on): (re)load the anchor */
    ZH.dnssec_enabled = want_dnssec;
}

/* A cached answer is data: it was fetched and validated (or not) under
 * whatever resolution mode was live at the moment it was fetched, and the
 * cache key (name+qtype+flags, see zh_dns.c's cache_get()) carries none of
 * that - it can't tell a plain-forwarded, unvalidated answer from a
 * root-hints-iterative, DNSSEC-validated one. Switching modes without
 * flushing lets an old answer from a weaker mode go on being served to every
 * client, unrevalidated, for up to its remaining cached TTL (as long as the
 * record's own TTL allows) - silently defeating the switch exactly the way
 * the stale-forwarder fail_or_retry() bug fixed in iter_job_done() did, just
 * at the cache layer instead of the retry layer. Every field below that
 * changes how a forward/iterative answer is produced must flush on change. */
static void apply_live(const char *key, const char *value) {
    if (!strcmp(key, "ZH_ITERATIVE") || !strcmp(key, "ZH_DNSSEC")) {
        recompute_iter_dnssec();
        zh_cache_flush();
    } else if (!strcmp(key, "ZH_DNSSEC_TA")) {
        if (ZH.dnssec_enabled) zh_dnssec_init();   /* reload with the new override (or back to built-in if cleared) */
        zh_cache_flush();
    } else if (!strcmp(key, "ZH_HOSTNAME")) {
        snprintf(ZH.hostname, sizeof(ZH.hostname), "%s", value);
    } else if (!strcmp(key, "ZH_DOMAIN")) {
        snprintf(ZH.domain, sizeof(ZH.domain), "%s", value);
    } else if (!strcmp(key, "ZH_SYNC_INTERVAL")) {
        int v = atoi(value);
        ZH.sync_interval = v > 0 ? v : 300;
    } else if (!strcmp(key, "ZH_OPEN")) {
        ZH.open_resolver = atoi(value) != 0;
    } else if (!strcmp(key, "ZH_RATE_LIMIT")) {
        ZH.rate_limit = atoi(value);
    } else if (!strcmp(key, "ZH_AAAA")) {
        ZH.aaaa_off = atoi(value) == 0;
    } else if (!strcmp(key, "ZH_PRIVACY")) {
        int p = atoi(value);
        ZH.privacy = (p < 0 || p > 3) ? 0 : p;
    } else if (!strcmp(key, "ZH_QUERY_LOG")) {
        ZH.qlog_disk = atoi(value) != 0;
    } else if (!strcmp(key, "ZH_ALLOW_NETS")) {
        char tmp[768];
        snprintf(tmp, sizeof(tmp), "%s", value);
        zh_cidr_t newacl[ZH_MAX_ACL];
        int cnt = 0;
        char *save = NULL;
        for (char *t = strtok_r(tmp, ", ", &save); t && cnt < ZH_MAX_ACL; t = strtok_r(NULL, ", ", &save))
            if (zh_cidr_parse(t, &newacl[cnt]) == 0) cnt++;
        memcpy(ZH.acl, newacl, sizeof(zh_cidr_t) * (size_t)cnt);
        ZH.acl_count = cnt;
    } else if (!strcmp(key, "ZH_UPSTREAMS")) {
        char tmp[600];
        snprintf(tmp, sizeof(tmp), "%s", value);
        zh_upstream_t newup[ZH_MAX_UP];
        int cnt = 0;
        char *save = NULL;
        for (char *t = strtok_r(tmp, ", ", &save); t && cnt < ZH_MAX_UP; t = strtok_r(NULL, ", ", &save))
            if (zh_upstream_parse(t, &newup[cnt]) == 0) cnt++;
        memcpy(ZH.up, newup, sizeof(zh_upstream_t) * (size_t)cnt);
        ZH.up_count = cnt;
        /* ZH_ITERATIVE's own field doc promises "unset auto-enables it only
         * when ZH_UPSTREAMS is empty" - that fallback reads ZH.up_count
         * (recompute_iter_dnssec() above), so emptying/filling the upstream
         * list has to re-run it live too, not just on the next restart. */
        recompute_iter_dnssec();
        zh_cache_flush();
    } else if (!strcmp(key, "ZH_HDGL_UPSTREAM")) {
        ZH.hdgl_upstream_accept = atoi(value) != 0;
    } else if (!strcmp(key, "ZH_BLOCK_MODE")) {
        ZH.block_mode = strcmp(value, "nxdomain") == 0 ? ZH_BLOCK_NXDOMAIN
                       : strcmp(value, "ip") == 0       ? ZH_BLOCK_IP
                                                         : ZH_BLOCK_NULL;
    } else if (!strcmp(key, "ZH_BLOCK_IP") || !strcmp(key, "ZH_BLOCK_IP6")) {
        if (ZH.block_mode == ZH_BLOCK_IP) {
            zh_addr_t b4;
            const char *v4 = getenv("ZH_BLOCK_IP");
            if (!v4 || !*v4) v4 = "0.0.0.0";
            if (zh_addr_parse(v4, &b4) == 0 && b4.fam == 4) memcpy(&ZH.block_ip4, b4.b, 4);
            const char *v6 = getenv("ZH_BLOCK_IP6");
            zh_addr_t b6;
            ZH.block_ip6_set = 0;
            if (v6 && *v6 && zh_addr_parse(v6, &b6) == 0 && b6.fam == 6) {
                ZH.block_ip6_set = 1;
                memcpy(ZH.block_ip6, b6.b, 16);
            }
        }
    } else if (!strcmp(key, "ZH_GRAVITY_INTERVAL_H")) {
        ZH.grav_interval_h = atoi(value);
    } else if (!strcmp(key, "ZH_GRAVITY_SCRIPT")) {
        snprintf(ZH.grav_script, sizeof(ZH.grav_script), "%s", value);
    } else if (!strcmp(key, "ZH_CACHE_MIN_TTL")) {
        ZH.cache_min_ttl = (uint32_t)atol(value);
    } else if (!strcmp(key, "ZH_CACHE_MAX_TTL")) {
        ZH.cache_max_ttl = (uint32_t)atol(value);
    } else if (!strcmp(key, "ZH_ADMIN_TOKEN")) {
        if (*value) snprintf(ZH.admin_token, sizeof(ZH.admin_token), "%s", value);
    } else if (!strcmp(key, "ZH_ADMIN_PLAIN")) {
        ZH.admin_plain = strcmp(value, "1") == 0 ? 1 : strcmp(value, "0") == 0 ? 0 : 2;
    }
    /* anything else reaching here has restart=0 in the table but no live
     * handler - shouldn't happen; the value is still env-set and persisted. */
}

void zh_config_json(zh_sb_t *sb) {
    zh_sb_printf(sb, "{\"env_file\":");
    zh_sb_json_str(sb, env_path());
    zh_sb_printf(sb, ",\"fields\":[");
    for (int i = 0; i < NFIELDS; i++) {
        const zhc_field_t *f = &FIELDS[i];
        const char *v = getenv(f->key);
        if (!v || !*v) v = f->def;
        if (f->secret && v && *v) v = "********";
        zh_sb_printf(sb, "%s{\"key\":", i ? "," : "");
        zh_sb_json_str(sb, f->key);
        zh_sb_printf(sb, ",\"category\":");
        zh_sb_json_str(sb, f->category);
        zh_sb_printf(sb, ",\"kind\":\"%s\",\"value\":", f->kind == ZHC_BOOL ? "bool" : f->kind == ZHC_INT ? "int" : "string");
        zh_sb_json_str(sb, v);
        zh_sb_printf(sb, ",\"default\":");
        zh_sb_json_str(sb, f->def);
        zh_sb_printf(sb, ",\"restart_required\":%s,\"secret\":%s,\"help\":", f->restart ? "true" : "false",
                     f->secret ? "true" : "false");
        zh_sb_json_str(sb, f->help);
        zh_sb_printf(sb, "}");
    }
    zh_sb_printf(sb, "]}");
}

int zh_config_set(const char *key, const char *value, int *out_restart) {
    const zhc_field_t *f = find_field(key);
    if (!f) return -1;
    zh_recover_before_change();
    setenv(key, value, 1);
    persist_kv(key, value);
    zh_recover_after_change();
    if (!f->restart) apply_live(key, value);
    if (out_restart) *out_restart = f->restart;
    return 0;
}

static void *restart_main(void *a) { (void)a; sleep(1); fprintf(stderr, "[ZH] restart requested: exiting with status 75 so the service manager starts it again\n"); fflush(stderr); _exit(75); return NULL; }
void zh_config_restart_daemon(void) {
    /* The daemon runs as an unprivileged user and may not call systemctl (it was "Access denied"). It leaves by itself with status 75 instead; the unit's
     * Restart=on-failure starts it again with the current env file. Outside a service manager this simply stops it. */
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, restart_main, NULL) != 0) fprintf(stderr, "[ZH] restart: could not start the exit timer\n");
    pthread_attr_destroy(&at);
}
