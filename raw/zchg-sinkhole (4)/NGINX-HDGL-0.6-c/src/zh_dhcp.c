/*
 * zh_dhcp.c - DHCPv4 server (RFC 2131/2132) so the sinkhole can replace the
 * router's DHCP and hand out itself as DNS. Replaces pihole's dnsmasq DHCP.
 *
 * Scope: one subnet, one address pool, static reservations by MAC, lease
 * persistence, hostnames from clients registered in DNS (name and name.<domain>).
 * Not implemented: DHCP relay option 82 policy, DHCPv6.
 *
 * Phase 4: when ZH_PEERS lists other DHCP-capable nodes sharing this same
 * ZH_DHCP_RANGE, the pool is auto-split across currently-healthy cluster
 * members (see dhcp_recompute_scope()) - multiple sinkhole nodes CAN now
 * run DHCP on the same subnet at once, each serving new leases only from
 * its own slice, and a dead member's slice is folded into the survivors
 * automatically. Running a single node with no ZH_PEERS behaves exactly
 * as before (one member, one slice: the whole range).
 *
 * Environment: ZH_DHCP=1  ZH_DHCP_RANGE=192.168.1.100,192.168.1.200
 *   ZH_DHCP_ROUTER=192.168.1.1  ZH_DHCP_NETMASK=255.255.255.0  ZH_DHCP_DNS=<this node>
 *   ZH_DHCP_LEASE_H=24  ZH_DHCP_DOMAIN=lan  ZH_DHCP_IFACE=eth0 (optional)
 *   ZH_DHCP_PORT=67  ZH_DHCP_CLIENT_PORT=68   (non-standard ports are for testing)
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_LEASES   2048
#define MAX_POOL     4096
#define OFFER_HOLD_S 60
#define DECLINE_S    600

enum { ST_OFFERED = 1, ST_LEASED = 2, ST_DECLINED = 3 };
enum { DISCOVER = 1, OFFER = 2, REQUEST = 3, DECLINE = 4, ACK = 5, NAK = 6, RELEASE = 7, INFORM = 8 };

static zh_lease_t g_l[MAX_LEASES];
static size_t g_n;
static int g_fd = -1;
static int g_enabled;
static uint32_t g_start, g_end;            /* host order */
static uint32_t g_mask, g_router, g_dns, g_server;   /* network order (mask/router/dns/server) */
static uint32_t g_lease_s = 24 * 3600;
static char g_domain[64] = "lan";
static uint16_t g_sport = 67, g_cport = 68;
static int g_dirty;
static time_t g_last_save;

/* ---- Phase 4: cluster auto-split of the DHCP pool -------------------------
 * ZH_DHCP_RANGE is configured IDENTICALLY on every DHCP-capable node, same
 * as ZH_PEERS (matching this codebase's existing convention - see
 * ZH_UPSTREAMS/ZH_PEERS in zh_core.c) - so every node can derive the SAME
 * partition of that one shared range purely from locally-known state
 * (ZH.peers[] + the lattice's own is_healthy flags, which already update
 * from the existing gossip protocol - see zchg_gossip_evict_dead_peers/
 * zchg_lattice_apply_gossip), with no new wire protocol or handshake.
 *
 * All currently-healthy DHCP-capable members (self always included) are
 * sorted by IP and the full range is cut into that many contiguous,
 * near-equal slices; this node serves the slice at its own sorted rank.
 * When a peer is marked unhealthy (its lattice entry, already tracked by
 * gossip eviction), it drops out of the member list on the next
 * recompute and its slice is folded into its still-healthy neighbors -
 * "taking over a dead node's scope" falls out of recomputing the same
 * deterministic partition over a smaller member set, rather than being a
 * separate takeover protocol. When it comes back (gossip marks it
 * healthy again), the same recompute hands its slice back.
 *
 * This restricts only NEW allocation (choose_ip()'s "first free" scan,
 * below) to this node's current slice; an existing lease, wherever its
 * address now falls, is still renewed/ACKed as long as it's anywhere in
 * the full configured pool (in_pool()) - a membership change never yanks
 * a lease already handed to a client, it only steers where the NEXT new
 * client in the pool gets placed. */
#define DHCP_MAX_MEMBERS (ZCHG_MAX_PEERS + 1)
static uint32_t g_slice_start, g_slice_end;    /* host order; this node's current slice */
static int      g_slice_member_count = 1;      /* for zh_dhcp_info() visibility */
static time_t   g_slice_computed_at;

static int peer_is_healthy(uint32_t ip_net) {
    if (!ZH.srv) return 1;
    for (uint32_t i = 0; i < ZH.srv->lattice.peer_count; i++)
        if (ZH.srv->lattice.peers[i].ip_addr == ip_net) return ZH.srv->lattice.peers[i].is_healthy;
    return 1;   /* not yet heard from over gossip - assume healthy rather than starving the range */
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void dhcp_recompute_scope(void) {
    uint32_t members[DHCP_MAX_MEMBERS];
    int n = 0;
    uint32_t self_net = 0;
    if (ZH.self_addr.fam == 4) memcpy(&self_net, ZH.self_addr.b, 4);
    members[n++] = self_net;
    if (ZH.srv) {
        for (int i = 0; i < ZH.peer_count && n < DHCP_MAX_MEMBERS; i++) {
            if (ZH.peers[i] == self_net) continue;
            if (!peer_is_healthy(ZH.peers[i])) continue;      /* dead node: its slice folds into the rest below */
            members[n++] = ZH.peers[i];
        }
    }
    qsort(members, (size_t)n, sizeof(uint32_t), u32_cmp);

    int my_rank = 0;
    for (int i = 0; i < n; i++) if (members[i] == self_net) { my_rank = i; break; }

    uint32_t total = g_end - g_start + 1;
    uint32_t per = total / (uint32_t)n;
    uint32_t extra = total % (uint32_t)n;        /* first `extra` slices get one additional address */
    uint32_t off = 0;
    for (int i = 0; i < my_rank; i++) off += per + (i < (int)extra ? 1 : 0);
    uint32_t mine = per + (my_rank < (int)extra ? 1 : 0);
    if (mine == 0) mine = 1;                     /* more members than addresses: everyone gets at least one slot */

    g_slice_start = g_start + off;
    g_slice_end = g_slice_start + mine - 1;
    if (g_slice_end > g_end) g_slice_end = g_end;
    g_slice_member_count = n;
    g_slice_computed_at = time(NULL);
}

int zh_dhcp_enabled(void) { return g_enabled; }
size_t zh_dhcp_lease_count(void) { return g_n; }
const zh_lease_t *zh_dhcp_lease_get(size_t i) { return i < g_n ? &g_l[i] : NULL; }

/* ---- persistence ----------------------------------------------------------- */

static void path_of(const char *name, char *out, size_t cap) { snprintf(out, cap, "%s/%s", ZH.data_dir, name); }

static void save_static(void) {
    char p[300], t[310];
    path_of("dhcp.static", p, sizeof(p));
    snprintf(t, sizeof(t), "%s.tmp", p);
    FILE *f = fopen(t, "w");
    if (!f) return;
    fputs("# mac ip [hostname]  (managed by the sinkhole UI/API)\n", f);
    for (size_t i = 0; i < g_n; i++) {
        if (!g_l[i].is_static) continue;
        char m[18], ip[INET_ADDRSTRLEN];
        zh_mac_str(g_l[i].mac, m);
        inet_ntop(AF_INET, &g_l[i].ip, ip, sizeof(ip));
        fprintf(f, "%s %s %s\n", m, ip, g_l[i].host);
    }
    fflush(f); fsync(fileno(f)); fclose(f);
    rename(t, p);
}

static void save_leases(void) {
    char p[300], t[310];
    path_of("dhcp.leases", p, sizeof(p));
    snprintf(t, sizeof(t), "%s.tmp", p);
    FILE *f = fopen(t, "w");
    if (!f) return;
    for (size_t i = 0; i < g_n; i++) {
        if (g_l[i].is_static || g_l[i].state == ST_OFFERED) continue;
        char m[18], ip[INET_ADDRSTRLEN];
        zh_mac_str(g_l[i].mac, m);
        inet_ntop(AF_INET, &g_l[i].ip, ip, sizeof(ip));
        fprintf(f, "%s %s %lld %d %s\n", m, ip, (long long)g_l[i].expires, g_l[i].state, g_l[i].host);
    }
    fflush(f); fsync(fileno(f)); fclose(f);
    rename(t, p);
    g_dirty = 0;
    g_last_save = time(NULL);
}

static void clean_host(char *dst, size_t cap, const char *src, size_t n) {
    size_t o = 0;
    for (size_t i = 0; i < n && src[i] && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '.') break;                                   /* hostname only, we add the domain ourselves */
        c = (unsigned char)tolower(c);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') dst[o++] = (char)c;
    }
    dst[o] = '\0';
}

static zh_lease_t *find_mac(const uint8_t *mac) {
    for (size_t i = 0; i < g_n; i++) if (memcmp(g_l[i].mac, mac, 6) == 0 && g_l[i].state != ST_DECLINED) return &g_l[i];
    return NULL;
}

static zh_lease_t *alloc_entry(void) {
    if (g_n < MAX_LEASES) return &g_l[g_n++];
    time_t now = time(NULL);                                   /* table full: reclaim an expired one */
    for (size_t i = 0; i < g_n; i++) if (!g_l[i].is_static && g_l[i].expires <= now) return &g_l[i];
    return NULL;
}

static void remove_entry(zh_lease_t *l) {
    *l = g_l[--g_n];
}

static void load_files(void) {
    char p[300];
    path_of("dhcp.static", p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (f) {
        char *line = NULL; size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            char mac[64], ip[64], host[128] = "";
            if (line[0] == '#' || sscanf(line, "%63s %63s %127s", mac, ip, host) < 2) continue;
            zh_dhcp_static_set(mac, ip, host);
        }
        free(line); fclose(f);
    }
    path_of("dhcp.leases", p, sizeof(p));
    f = fopen(p, "r");
    if (f) {
        char *line = NULL; size_t cap = 0;
        time_t now = time(NULL);
        while (getline(&line, &cap, f) > 0) {
            char mac[64], ip[64], host[128] = "";
            long long exp; int st;
            if (sscanf(line, "%63s %63s %lld %d %127s", mac, ip, &exp, &st, host) < 4) continue;
            if (exp <= now && st != ST_DECLINED) continue;
            uint8_t m[6]; struct in_addr a;
            if (zh_parse_mac(mac, m) != 0 || inet_pton(AF_INET, ip, &a) != 1) continue;
            zh_lease_t *l = alloc_entry();
            if (!l) break;
            memset(l, 0, sizeof(*l));
            memcpy(l->mac, m, 6);
            l->ip = a.s_addr;
            l->expires = (time_t)exp;
            l->state = (uint8_t)st;
            clean_host(l->host, sizeof(l->host), host, strlen(host));
        }
        free(line); fclose(f);
    }
}

/* ---- static reservations -------------------------------------------------------- */

int zh_dhcp_static_set(const char *mac, const char *ip, const char *host) {
    uint8_t m[6]; struct in_addr a;
    if (zh_parse_mac(mac, m) != 0 || inet_pton(AF_INET, ip, &a) != 1) return -1;
    char hn[64];
    clean_host(hn, sizeof(hn), host ? host : "", host ? strlen(host) : 0);
    for (size_t i = 0; i < g_n; i++) {                           /* drop any other holder of this address */
        if (g_l[i].ip == a.s_addr && memcmp(g_l[i].mac, m, 6) != 0 && !g_l[i].is_static) { remove_entry(&g_l[i]); i--; }
        else if (g_l[i].ip == a.s_addr && memcmp(g_l[i].mac, m, 6) != 0 && g_l[i].is_static) return -1;   /* already reserved */
    }
    zh_lease_t *l = NULL;
    for (size_t i = 0; i < g_n; i++) if (memcmp(g_l[i].mac, m, 6) == 0 && g_l[i].state != ST_DECLINED) { l = &g_l[i]; break; }
    if (!l) l = alloc_entry();
    if (!l) return -1;
    memset(l, 0, sizeof(*l));
    memcpy(l->mac, m, 6);
    l->ip = a.s_addr;
    l->is_static = 1;
    l->state = ST_LEASED;
    snprintf(l->host, sizeof(l->host), "%s", hn);
    save_static();
    g_dirty = 1;
    return 0;
}

int zh_dhcp_static_delete(const char *mac) {
    uint8_t m[6];
    if (zh_parse_mac(mac, m) != 0) return -1;
    for (size_t i = 0; i < g_n; i++) {
        if (g_l[i].is_static && memcmp(g_l[i].mac, m, 6) == 0) { remove_entry(&g_l[i]); save_static(); g_dirty = 1; return 1; }
    }
    return 0;
}

/* ---- DNS integration -------------------------------------------------------------- */

static int active(const zh_lease_t *l, time_t now) {
    return l->state == ST_LEASED && (l->is_static || l->expires > now) && l->host[0];
}

int zh_dhcp_lookup_name(const char *name, uint32_t *ip_net) {
    if (g_n == 0) return 0;
    size_t nl = strlen(name), dl = strlen(g_domain);
    char host[64];
    const char *dot = strchr(name, '.');
    if (dot) {
        if (nl <= dl + 1 || strcmp(name + nl - dl, g_domain) != 0 || name[nl - dl - 1] != '.') return 0;
        size_t hl = nl - dl - 1;
        if (hl >= sizeof(host) || memchr(name, '.', hl)) return 0;
        memcpy(host, name, hl);
        host[hl] = '\0';
    } else {
        if (nl >= sizeof(host)) return 0;
        memcpy(host, name, nl + 1);
    }
    time_t now = time(NULL);
    for (size_t i = 0; i < g_n; i++)
        if (active(&g_l[i], now) && strcmp(g_l[i].host, host) == 0) { *ip_net = g_l[i].ip; return 1; }
    return 0;
}

int zh_dhcp_lookup_ptr(uint32_t ip_net, char *out, size_t cap) {
    time_t now = time(NULL);
    for (size_t i = 0; i < g_n; i++)
        if (g_l[i].ip == ip_net && active(&g_l[i], now)) { snprintf(out, cap, "%s.%s", g_l[i].host, g_domain); return 1; }
    return 0;
}

/* ---- allocation ---------------------------------------------------------------------- */

static int in_pool(uint32_t ip_host) { return ip_host >= g_start && ip_host <= g_end; }

static int ip_taken(uint32_t ip_net, const uint8_t *except_mac, time_t now) {
    for (size_t i = 0; i < g_n; i++) {
        if (g_l[i].ip != ip_net) continue;
        if (except_mac && memcmp(g_l[i].mac, except_mac, 6) == 0 && g_l[i].state != ST_DECLINED) continue;
        if (g_l[i].is_static) return 1;
        if (g_l[i].state == ST_DECLINED || g_l[i].expires > now) return 1;
    }
    return 0;
}

static uint32_t choose_ip(const uint8_t *mac, uint32_t requested_net, time_t now) {
    for (size_t i = 0; i < g_n; i++)                             /* 1. reservation */
        if (g_l[i].is_static && memcmp(g_l[i].mac, mac, 6) == 0) return g_l[i].ip;
    zh_lease_t *cur = find_mac(mac);                             /* 2. what they already have */
    if (cur && cur->expires > now && in_pool(ntohl(cur->ip))) return cur->ip;
    if (requested_net && in_pool(ntohl(requested_net)) && !ip_taken(requested_net, mac, now)) return requested_net;
    for (uint32_t h = g_slice_start; h <= g_slice_end; h++) {    /* 3. first free, in THIS node's cluster slice */
        uint32_t n = htonl(h);
        if (n == g_server || n == g_router) continue;
        if (!ip_taken(n, mac, now)) return n;
    }
    return 0;
}

/* ---- packet I/O --------------------------------------------------------------------------- */

typedef struct { uint8_t msgtype; uint32_t req_ip, server_id; char host[64]; } opts_t;

static void parse_opts(const uint8_t *p, size_t n, opts_t *o) {
    memset(o, 0, sizeof(*o));
    size_t i = 240;
    while (i < n) {
        uint8_t c = p[i++];
        if (c == 255) break;
        if (c == 0) continue;
        if (i >= n) break;
        uint8_t l = p[i++];
        if (i + l > n) break;
        if (c == 53 && l == 1) o->msgtype = p[i];
        else if (c == 50 && l == 4) memcpy(&o->req_ip, p + i, 4);
        else if (c == 54 && l == 4) memcpy(&o->server_id, p + i, 4);
        else if (c == 12) clean_host(o->host, sizeof(o->host), (const char *)p + i, l);
        i += l;
    }
}

static size_t put_opt(uint8_t *b, size_t o, uint8_t code, const void *v, uint8_t l) {
    b[o++] = code; b[o++] = l; memcpy(b + o, v, l);
    return o + l;
}

static void reply(const uint8_t *req, const struct sockaddr_in *from, int type, uint32_t yiaddr, int with_lease) {
    uint8_t b[600];
    memset(b, 0, sizeof(b));
    b[0] = 2; b[1] = req[1]; b[2] = req[2];
    memcpy(b + 4, req + 4, 4);                                   /* xid */
    memcpy(b + 10, req + 10, 2);                                 /* flags */
    if (type == ACK && yiaddr == 0) memcpy(b + 12, req + 12, 4); /* INFORM: echo ciaddr */
    memcpy(b + 16, &yiaddr, 4);
    memcpy(b + 20, &g_server, 4);                                /* siaddr */
    memcpy(b + 24, req + 24, 4);                                 /* giaddr */
    memcpy(b + 28, req + 28, 16);                                /* chaddr */
    b[236] = 99; b[237] = 130; b[238] = 83; b[239] = 99;
    size_t o = 240;
    uint8_t t = (uint8_t)type;
    o = put_opt(b, o, 53, &t, 1);
    o = put_opt(b, o, 54, &g_server, 4);
    if (type != NAK) {
        if (with_lease) {
            uint32_t ls = htonl(g_lease_s), t1 = htonl(g_lease_s / 2), t2 = htonl(g_lease_s / 8 * 7);
            o = put_opt(b, o, 51, &ls, 4);
            o = put_opt(b, o, 58, &t1, 4);
            o = put_opt(b, o, 59, &t2, 4);
        }
        o = put_opt(b, o, 1, &g_mask, 4);
        if (g_router) o = put_opt(b, o, 3, &g_router, 4);
        o = put_opt(b, o, 6, &g_dns, 4);
        o = put_opt(b, o, 15, g_domain, (uint8_t)strlen(g_domain));
        uint32_t bc = (g_server & g_mask) | ~g_mask;
        o = put_opt(b, o, 28, &bc, 4);
    } else {
        o = put_opt(b, o, 56, "requested address not available", 31);
    }
    b[o++] = 255;
    if (o < 300) o = 300;

    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    uint32_t giaddr, ciaddr;
    memcpy(&giaddr, req + 24, 4);
    memcpy(&ciaddr, req + 12, 4);
    if (giaddr) { to.sin_addr.s_addr = giaddr; to.sin_port = htons(g_sport); }               /* via relay */
    else if (type == NAK || (from->sin_addr.s_addr == 0 && !ciaddr)) { to.sin_addr.s_addr = INADDR_BROADCAST; to.sin_port = htons(g_cport); }
    else if (ciaddr) { to.sin_addr.s_addr = ciaddr; to.sin_port = htons(g_cport); }          /* renewing client */
    else { to.sin_addr = from->sin_addr; to.sin_port = htons(g_cport); }                       /* unicast-capable source */
    (void)sendto(g_fd, b, o, 0, (struct sockaddr *)&to, sizeof(to));
}

static void handle(const uint8_t *p, size_t n, const struct sockaddr_in *from) {
    if (n < 241 || p[0] != 1 || p[1] != 1 || p[2] != 6 || p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99) return;
    opts_t o;
    parse_opts(p, n, &o);
    if (!o.msgtype) return;
    const uint8_t *mac = p + 28;
    time_t now = time(NULL);
    uint32_t ciaddr;
    memcpy(&ciaddr, p + 12, 4);

    if (o.server_id && o.server_id != g_server && o.msgtype != DISCOVER && o.msgtype != INFORM) return;   /* meant for another server */

    switch (o.msgtype) {
    case DISCOVER: {
        uint32_t ip = choose_ip(mac, o.req_ip, now);
        if (!ip) { fprintf(stderr, "[ZH] DHCP pool exhausted\n"); return; }
        zh_lease_t *l = find_mac(mac);
        if (!l) l = alloc_entry();
        if (!l) return;
        int was_static = l->is_static;
        if (!was_static) {
            memset(l, 0, sizeof(*l));
            memcpy(l->mac, mac, 6);
            l->state = ST_OFFERED;
            l->expires = now + OFFER_HOLD_S;
            snprintf(l->host, sizeof(l->host), "%s", o.host);
        }
        l->ip = ip;
        reply(p, from, OFFER, ip, 1);
        break;
    }
    case REQUEST: {
        uint32_t want = o.req_ip ? o.req_ip : ciaddr;
        zh_lease_t *l = find_mac(mac);
        int ok = 0;
        if (l && l->is_static) ok = want == l->ip;
        else if (l && want == l->ip && l->expires > now) ok = 1;
        else if (!l && want && in_pool(ntohl(want)) && !ip_taken(want, mac, now)) ok = 1;      /* INIT-REBOOT after our restart */
        else if (l && want && in_pool(ntohl(want)) && !ip_taken(want, mac, now)) ok = 1;
        if (!ok) { reply(p, from, NAK, 0, 0); break; }
        if (!l) { l = alloc_entry(); if (!l) return; memset(l, 0, sizeof(*l)); memcpy(l->mac, mac, 6); }
        l->ip = want;
        if (!l->is_static) { l->state = ST_LEASED; l->expires = now + g_lease_s; if (o.host[0]) snprintf(l->host, sizeof(l->host), "%s", o.host); }
        else if (!l->host[0] && o.host[0]) snprintf(l->host, sizeof(l->host), "%s", o.host);
        g_dirty = 1;
        reply(p, from, ACK, want, 1);
        break;
    }
    case RELEASE: {
        zh_lease_t *l = find_mac(mac);
        if (l && !l->is_static && l->ip == ciaddr) { remove_entry(l); g_dirty = 1; }
        break;
    }
    case DECLINE: {
        if (!o.req_ip) break;
        zh_lease_t *l = find_mac(mac);
        if (l && !l->is_static) remove_entry(l);
        zh_lease_t *d = alloc_entry();
        if (d) { memset(d, 0, sizeof(*d)); d->ip = o.req_ip; d->state = ST_DECLINED; d->expires = now + DECLINE_S; g_dirty = 1; }
        break;
    }
    case INFORM:
        reply(p, from, ACK, 0, 0);
        break;
    default: break;
    }
}

/* ---- lifecycle -------------------------------------------------------------------------------- */

static const char *envs(const char *k, const char *d) { const char *v = getenv(k); return (v && *v) ? v : d; }

int zh_dhcp_init(void) {
    const char *dom = envs("ZH_DHCP_DOMAIN", ZH.domain[0] ? ZH.domain : "lan");
    snprintf(g_domain, sizeof(g_domain), "%s", dom);
    g_sport = (uint16_t)atoi(envs("ZH_DHCP_PORT", "67"));
    g_cport = (uint16_t)atoi(envs("ZH_DHCP_CLIENT_PORT", "68"));
    g_enabled = 0;
    load_files();                                                /* reservations are kept even while the server is off */

    if (strcmp(envs("ZH_DHCP", "0"), "1") != 0) return 0;

    char range[128];
    snprintf(range, sizeof(range), "%s", envs("ZH_DHCP_RANGE", ""));
    char *comma = strchr(range, ',');
    struct in_addr a, b, nm, rt, dn;
    if (!comma) { fprintf(stderr, "[ZH] ZH_DHCP=1 needs ZH_DHCP_RANGE=first,last\n"); return -1; }
    *comma = '\0';
    if (inet_pton(AF_INET, range, &a) != 1 || inet_pton(AF_INET, comma + 1, &b) != 1) { fprintf(stderr, "[ZH] bad ZH_DHCP_RANGE\n"); return -1; }
    g_start = ntohl(a.s_addr); g_end = ntohl(b.s_addr);
    if (g_end < g_start || g_end - g_start >= MAX_POOL) { fprintf(stderr, "[ZH] ZH_DHCP_RANGE must be 1..%d addresses\n", MAX_POOL); return -1; }
    if (inet_pton(AF_INET, envs("ZH_DHCP_NETMASK", "255.255.255.0"), &nm) != 1) return -1;
    g_mask = nm.s_addr;
    g_router = inet_pton(AF_INET, envs("ZH_DHCP_ROUTER", "0.0.0.0"), &rt) == 1 ? rt.s_addr : 0;
    if (!g_router) fprintf(stderr, "[ZH] warning: ZH_DHCP_ROUTER not set; clients will get no default gateway\n");
    if (ZH.self_addr.fam != 4) { fprintf(stderr, "[ZH] DHCP needs an IPv4 LN_LOCAL_NODE\n"); return -1; }
    memcpy(&g_server, ZH.self_addr.b, 4);
    const char *dns = getenv("ZH_DHCP_DNS");
    g_dns = (dns && *dns && inet_pton(AF_INET, dns, &dn) == 1) ? dn.s_addr : g_server;
    long lh = atol(envs("ZH_DHCP_LEASE_H", "24"));
    g_lease_s = (uint32_t)((lh < 1 ? 1 : lh > 24 * 365 ? 24 * 365 : lh) * 3600);

    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_fd < 0) { perror("[ZH] dhcp socket"); return -1; }
    int one = 1;
    setsockopt(g_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(g_fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    const char *ifc = getenv("ZH_DHCP_IFACE");
    if (ifc && *ifc && setsockopt(g_fd, SOL_SOCKET, SO_BINDTODEVICE, ifc, (socklen_t)strlen(ifc)) != 0)
        fprintf(stderr, "[ZH] cannot bind DHCP to %s (%s); listening on all interfaces\n", ifc, strerror(errno));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_sport), .sin_addr.s_addr = INADDR_ANY };
    if (bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        fprintf(stderr, "[ZH] cannot bind DHCP port %u: %s\n", g_sport, strerror(errno));
        close(g_fd); g_fd = -1;
        return -1;
    }
    fcntl(g_fd, F_SETFL, fcntl(g_fd, F_GETFL, 0) | O_NONBLOCK);
    g_enabled = 1;
    g_slice_start = g_start; g_slice_end = g_end;   /* until the first recompute below settles it */
    dhcp_recompute_scope();
    char s1[32], s2[32], s3[32], s4[32];
    inet_ntop(AF_INET, &a, s1, sizeof(s1)); inet_ntop(AF_INET, &b, s2, sizeof(s2));
    struct in_addr sa1 = { .s_addr = htonl(g_slice_start) }, sa2 = { .s_addr = htonl(g_slice_end) };
    inet_ntop(AF_INET, &sa1, s3, sizeof(s3)); inet_ntop(AF_INET, &sa2, s4, sizeof(s4));
    fprintf(stderr, "[ZH] DHCP server on, pool %s - %s, lease %lu h, domain .%s\n", s1, s2, (unsigned long)(g_lease_s / 3600), g_domain);
    if (g_slice_member_count > 1)
        fprintf(stderr, "[ZH] DHCP cluster split: %d member(s), this node serves new leases %s - %s\n",
                g_slice_member_count, s3, s4);
    return 0;
}

void zh_dhcp_fill_fds(fd_set *rd, int *maxfd) {
    if (g_fd >= 0 && g_fd < FD_SETSIZE) { FD_SET(g_fd, rd); if (g_fd > *maxfd) *maxfd = g_fd; }
}

void zh_dhcp_service(fd_set *rd) {
    if (g_fd < 0 || !FD_ISSET(g_fd, rd)) return;
    uint8_t buf[1500];
    for (int i = 0; i < 64; i++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(g_fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n < 0) break;
        handle(buf, (size_t)n, &from);
    }
}

void zh_dhcp_tick(time_t now) {
    for (size_t i = 0; i < g_n; i++) {
        zh_lease_t *l = &g_l[i];
        if (!l->is_static && l->expires <= now && (l->state == ST_OFFERED || l->state == ST_DECLINED)) { remove_entry(l); i--; }
    }
    if (g_dirty && now - g_last_save >= 5) save_leases();

    /* Recompute the cluster slice on the same cadence gossip evicts dead
     * peers (zchg_GOSSIP_INTERVAL, see zchg_http.c's event loop) so a
     * takeover/handback follows peer health within one eviction cycle,
     * without recomputing on every single tick. */
    if (g_enabled && g_slice_member_count >= 1 && now - g_slice_computed_at >= zchg_GOSSIP_INTERVAL)
        dhcp_recompute_scope();
}

void zh_dhcp_info(zh_sb_t *sb) {
    char s1[32] = "", s2[32] = "", rt[32] = "", dn[32] = "", sl1[32] = "", sl2[32] = "";
    struct in_addr a = { .s_addr = htonl(g_start) }, b = { .s_addr = htonl(g_end) }, r = { .s_addr = g_router }, d = { .s_addr = g_dns };
    struct in_addr sa1 = { .s_addr = htonl(g_slice_start) }, sa2 = { .s_addr = htonl(g_slice_end) };
    if (g_enabled) {
        inet_ntop(AF_INET, &a, s1, sizeof(s1)); inet_ntop(AF_INET, &b, s2, sizeof(s2));
        inet_ntop(AF_INET, &r, rt, sizeof(rt)); inet_ntop(AF_INET, &d, dn, sizeof(dn));
        inet_ntop(AF_INET, &sa1, sl1, sizeof(sl1)); inet_ntop(AF_INET, &sa2, sl2, sizeof(sl2));
    }
    zh_sb_printf(sb, "\"enabled\":%s,\"range_start\":\"%s\",\"range_end\":\"%s\",\"router\":\"%s\",\"dns\":\"%s\",\"lease_hours\":%u,"
                     "\"cluster_members\":%d,\"slice_start\":\"%s\",\"slice_end\":\"%s\",\"domain\":",
                 g_enabled ? "true" : "false", s1, s2, rt, dn, g_lease_s / 3600, g_slice_member_count, sl1, sl2);
    zh_sb_json_str(sb, g_domain);
}
