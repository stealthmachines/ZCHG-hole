/*
 * zh_dhcp6.c - DHCPv6 server (RFC 8415), mirroring zh_dhcp.c (DHCPv4) 1:1:
 * stateful IA_NA address leases, the same cluster-aware pool-split/failover
 * model (via the shared zh_cluster.c helper), static reservations (keyed by
 * client DUID + IAID, since v6 has no MAC), and full lease-state
 * replication over the same anti-entropy sync channel as v4 (zh_sync.c's
 * "6" lines). Prefix Delegation (IA_PD) is intentionally out of scope - see
 * README-HOLE.md.
 *
 * The pool lives within ONE configured /64-equivalent prefix (the upper 64
 * bits of ZH_DHCP6_RANGE's two endpoints, which must match); only the
 * lower 64 bits (the "host identifier") are partitioned/allocated, exactly
 * the way zh_dhcp.c partitions a flat 32-bit host range - zh_cluster_slice()
 * is the same function, just fed a 64-bit range here instead of 32-bit.
 *
 * Environment: ZH_DHCP6=1  ZH_DHCP6_RANGE=fd00::100,fd00::200
 *   ZH_DHCP6_DNS=<this node>  ZH_DHCP6_DOMAIN=lan  ZH_DHCP6_LEASE_H=24
 *   ZH_DHCP6_IFACE=eth0 (required: needed to join the DHCPv6 multicast
 *   group ff02::1:2 that real clients send SOLICIT/REQUEST to)
 *   ZH_DHCP6_PORT=547  ZH_DHCP6_CLIENT_PORT=546  (non-standard: testing only)
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_LEASES6   2048
#define MAX_POOL6     4096
#define OFFER_HOLD_S6 60
#define DECLINE_S6    600

enum { ST6_OFFERED = 1, ST6_LEASED = 2, ST6_DECLINED = 3 };
enum { DH6_SOLICIT = 1, DH6_ADVERTISE = 2, DH6_REQUEST = 3, DH6_CONFIRM = 4, DH6_RENEW = 5,
       DH6_REBIND = 6, DH6_REPLY = 7, DH6_RELEASE = 8, DH6_DECLINE = 9, DH6_RECONFIGURE = 10,
       DH6_INFORMATION_REQUEST = 11 };
enum { OPT_CLIENTID = 1, OPT_SERVERID = 2, OPT_IA_NA = 3, OPT_IAADDR = 5, OPT_ORO = 6,
       OPT_ELAPSED_TIME = 8, OPT_STATUS_CODE = 13, OPT_DNS_SERVERS = 23, OPT_DOMAIN_LIST = 24,
       OPT_CLIENT_FQDN = 39 };
enum { DH6STAT_SUCCESS = 0, DH6STAT_NOADDRSAVAIL = 2, DH6STAT_NOBINDING = 3 };

static zh_lease6_t g_l[MAX_LEASES6];
static size_t g_n;
static int g_fd = -1;
static int g_enabled;
static uint8_t g_prefix[16];                /* upper 64 bits fixed, lower 64 bits are the pool */
static uint64_t g_start, g_end;             /* host order; lower 64 bits of the range */
static uint8_t g_dns6[16];
static char g_domain[64] = "lan";
static uint32_t g_lease_s = 24 * 3600;
static uint16_t g_sport = 547, g_cport = 546;
static int g_dirty;
static time_t g_last_save;
static uint8_t g_duid[ZH_DUID_MAX];
static uint8_t g_duid_len;

static uint64_t g_slice_start, g_slice_end;
static int      g_slice_member_count = 1;
static time_t   g_slice_computed_at;

static void dhcp6_recompute_scope(void) {
    uint64_t s, e; int n;
    zh_cluster_slice(g_start, g_end, &s, &e, &n);
    g_slice_start = s; g_slice_end = e; g_slice_member_count = n;
    g_slice_computed_at = time(NULL);
}

static uint64_t host_id_of(const uint8_t ip[16]) {
    uint64_t v = 0;
    for (int i = 8; i < 16; i++) v = (v << 8) | ip[i];
    return v;
}
static void ip_of_host_id(uint64_t h, uint8_t out[16]) {
    memcpy(out, g_prefix, 8);
    for (int i = 15; i >= 8; i--) { out[i] = (uint8_t)(h & 0xFF); h >>= 8; }
}

int zh_dhcp6_enabled(void) { return g_enabled; }
size_t zh_dhcp6_lease_count(void) { return g_n; }
const zh_lease6_t *zh_dhcp6_lease_get(size_t i) { return i < g_n ? &g_l[i] : NULL; }
size_t zh_dhcp6_lease_raw_count(void) { return g_n; }
const zh_lease6_t *zh_dhcp6_lease_raw_get(size_t i) { return i < g_n ? &g_l[i] : NULL; }

/* ---- persistence ----------------------------------------------------------- */

static void path_of(const char *name, char *out, size_t cap) { snprintf(out, cap, "%s/%s", ZH.data_dir, name); }

static void clean_host(char *dst, size_t cap, const char *src, size_t n) {
    size_t o = 0;
    for (size_t i = 0; i < n && src[i] && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '.') break;
        c = (unsigned char)tolower(c);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') dst[o++] = (char)c;
    }
    dst[o] = '\0';
}

static void save_static(void) {
    char p[300], t[310];
    path_of("dhcp6.static", p, sizeof(p));
    snprintf(t, sizeof(t), "%s.tmp", p);
    FILE *f = fopen(t, "w");
    if (!f) return;
    fputs("# duid-hex iaid ip [hostname]  (managed by the sinkhole UI/API)\n", f);
    for (size_t i = 0; i < g_n; i++) {
        if (!g_l[i].is_static || g_l[i].deleted) continue;
        char dh[2 * ZH_DUID_MAX + 1], ip[INET6_ADDRSTRLEN];
        zh_hex_str(g_l[i].duid, g_l[i].duid_len, dh, sizeof(dh));
        inet_ntop(AF_INET6, g_l[i].ip, ip, sizeof(ip));
        fprintf(f, "%s %u %s %s %llu\n", dh, (unsigned)g_l[i].iaid, ip, g_l[i].host, (unsigned long long)g_l[i].mtime_ms);
    }
    fflush(f); fsync(fileno(f)); fclose(f);
    rename(t, p);
}

static void save_leases(void) {
    char p[300], t[310];
    path_of("dhcp6.leases", p, sizeof(p));
    snprintf(t, sizeof(t), "%s.tmp", p);
    FILE *f = fopen(t, "w");
    if (!f) return;
    for (size_t i = 0; i < g_n; i++) {
        if (g_l[i].is_static || g_l[i].state == ST6_OFFERED) continue;
        char dh[2 * ZH_DUID_MAX + 1], ip[INET6_ADDRSTRLEN];
        zh_hex_str(g_l[i].duid, g_l[i].duid_len, dh, sizeof(dh));
        inet_ntop(AF_INET6, g_l[i].ip, ip, sizeof(ip));
        fprintf(f, "%s %u %s %lld %d %s %llu %d\n", dh, (unsigned)g_l[i].iaid, ip, (long long)g_l[i].expires,
                g_l[i].state, g_l[i].host, (unsigned long long)g_l[i].mtime_ms, g_l[i].deleted);
    }
    fflush(f); fsync(fileno(f)); fclose(f);
    rename(t, p);
    g_dirty = 0;
    g_last_save = time(NULL);
}

static zh_lease6_t *find(const uint8_t *duid, uint8_t duid_len, uint32_t iaid) {
    for (size_t i = 0; i < g_n; i++)
        if (g_l[i].duid_len == duid_len && memcmp(g_l[i].duid, duid, duid_len) == 0 && g_l[i].iaid == iaid &&
            g_l[i].state != ST6_DECLINED && !g_l[i].deleted)
            return &g_l[i];
    return NULL;
}

static zh_lease6_t *alloc_entry(void) {
    if (g_n < MAX_LEASES6) return &g_l[g_n++];
    time_t now = time(NULL);
    for (size_t i = 0; i < g_n; i++) if (!g_l[i].is_static && g_l[i].deleted) return &g_l[i];
    for (size_t i = 0; i < g_n; i++) if (!g_l[i].is_static && g_l[i].expires <= now) return &g_l[i];
    return NULL;
}

static void load_files(void) {
    char p[300];
    path_of("dhcp6.static", p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (f) {
        char *line = NULL; size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            char duidhex[64], ip[64], host[128] = ""; unsigned iaid;
            if (line[0] == '#' || sscanf(line, "%63s %u %63s %127s", duidhex, &iaid, ip, host) < 3) continue;
            zh_dhcp6_static_set(duidhex, iaid, ip, host);
        }
        free(line); fclose(f);
    }
    path_of("dhcp6.leases", p, sizeof(p));
    f = fopen(p, "r");
    if (f) {
        char *line = NULL; size_t cap = 0;
        time_t now = time(NULL);
        while (getline(&line, &cap, f) > 0) {
            char duidhex[64], ip[64], host[128] = ""; unsigned iaid; long long exp; int st;
            unsigned long long mt = 0; int del = 0;
            int got = sscanf(line, "%63s %u %63s %lld %d %127s %llu %d", duidhex, &iaid, ip, &exp, &st, host, &mt, &del);
            if (got < 5) continue;
            if (exp <= now && st != ST6_DECLINED) continue;
            uint8_t duid[ZH_DUID_MAX]; size_t dlen; uint8_t a[16];
            if (zh_parse_hex(duidhex, duid, sizeof(duid), &dlen) != 0 || inet_pton(AF_INET6, ip, a) != 1) continue;
            zh_lease6_t *l = alloc_entry();
            if (!l) break;
            memset(l, 0, sizeof(*l));
            memcpy(l->duid, duid, dlen); l->duid_len = (uint8_t)dlen;
            l->iaid = iaid;
            memcpy(l->ip, a, 16);
            l->expires = (time_t)exp;
            l->state = (uint8_t)st;
            l->mtime_ms = (uint64_t)mt;
            l->deleted = (uint8_t)(del ? 1 : 0);
            clean_host(l->host, sizeof(l->host), host, strlen(host));
        }
        free(line); fclose(f);
    }
}

/* ---- lease replication (mirrors zh_dhcp_lease_merge() exactly) ------------ */

int zh_dhcp6_lease_merge(const uint8_t *duid, uint8_t duid_len, uint32_t iaid, const uint8_t ip[16],
                         time_t expires, int state, int is_static, const char *host,
                         uint64_t mtime_ms, int deleted, int from_peer) {
    zh_lease6_t *l = NULL;
    for (size_t i = 0; i < g_n; i++)
        if (g_l[i].duid_len == duid_len && memcmp(g_l[i].duid, duid, duid_len) == 0 && g_l[i].iaid == iaid) { l = &g_l[i]; break; }
    if (!mtime_ms) mtime_ms = zh_wall_ms();
    if (l) {
        if (from_peer && mtime_ms <= l->mtime_ms) return 0;
        if (!from_peer && mtime_ms <= l->mtime_ms) mtime_ms = l->mtime_ms + 1;
    } else {
        if (deleted) return 0;
        l = alloc_entry();
        if (!l) return -1;
        memset(l, 0, sizeof(*l));
        memcpy(l->duid, duid, duid_len); l->duid_len = duid_len;
        l->iaid = iaid;
    }
    memcpy(l->ip, ip, 16);
    l->expires = expires;
    l->state = (uint8_t)state;
    l->is_static = is_static ? 1 : 0;
    if (host) snprintf(l->host, sizeof(l->host), "%s", host);
    l->mtime_ms = mtime_ms;
    l->deleted = deleted ? 1 : 0;
    g_dirty = 1;
    if (!from_peer) zh_sync_mark_dirty();
    return 1;
}

/* ---- static reservations -------------------------------------------------- */

int zh_dhcp6_static_set(const char *duid_hex, uint32_t iaid, const char *ip, const char *host) {
    uint8_t duid[ZH_DUID_MAX]; size_t dlen; uint8_t a[16];
    if (zh_parse_hex(duid_hex, duid, sizeof(duid), &dlen) != 0 || inet_pton(AF_INET6, ip, a) != 1) return -1;
    char hn[64];
    clean_host(hn, sizeof(hn), host ? host : "", host ? strlen(host) : 0);
    for (size_t i = 0; i < g_n; i++) {                             /* drop any other holder of this address */
        if (g_l[i].deleted || memcmp(g_l[i].ip, a, 16) != 0) continue;
        if (g_l[i].duid_len == dlen && memcmp(g_l[i].duid, duid, dlen) == 0 && g_l[i].iaid == iaid) continue;
        if (g_l[i].is_static) return -1;
        zh_dhcp6_lease_merge(g_l[i].duid, g_l[i].duid_len, g_l[i].iaid, g_l[i].ip, time(NULL), ST6_LEASED, 0, g_l[i].host, 0, 1, 0);
    }
    int rc = zh_dhcp6_lease_merge(duid, (uint8_t)dlen, iaid, a, 0, ST6_LEASED, 1, hn, 0, 0, 0);
    if (rc < 0) return -1;
    save_static();
    return 0;
}

int zh_dhcp6_static_delete(const char *duid_hex, uint32_t iaid) {
    uint8_t duid[ZH_DUID_MAX]; size_t dlen;
    if (zh_parse_hex(duid_hex, duid, sizeof(duid), &dlen) != 0) return -1;
    for (size_t i = 0; i < g_n; i++) {
        if (g_l[i].is_static && !g_l[i].deleted && g_l[i].duid_len == dlen && memcmp(g_l[i].duid, duid, dlen) == 0 && g_l[i].iaid == iaid) {
            zh_dhcp6_lease_merge(duid, (uint8_t)dlen, iaid, g_l[i].ip, time(NULL), ST6_LEASED, 1, g_l[i].host, 0, 1, 0);
            save_static();
            return 1;
        }
    }
    return 0;
}

/* ---- DNS integration ------------------------------------------------------- */

static int active(const zh_lease6_t *l, time_t now) {
    return !l->deleted && l->state == ST6_LEASED && (l->is_static || l->expires > now) && l->host[0];
}

int zh_dhcp6_lookup_name(const char *name, uint8_t out_ip[16]) {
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
        if (active(&g_l[i], now) && strcmp(g_l[i].host, host) == 0) { memcpy(out_ip, g_l[i].ip, 16); return 1; }
    return 0;
}

int zh_dhcp6_lookup_ptr(const uint8_t ip[16], char *out, size_t cap) {
    time_t now = time(NULL);
    for (size_t i = 0; i < g_n; i++)
        if (memcmp(g_l[i].ip, ip, 16) == 0 && active(&g_l[i], now)) { snprintf(out, cap, "%s.%s", g_l[i].host, g_domain); return 1; }
    return 0;
}

/* ---- allocation ------------------------------------------------------------ */

static int in_pool(uint64_t h) { return h >= g_start && h <= g_end; }

static int ip_taken(const uint8_t ip[16], const uint8_t *except_duid, uint8_t except_dlen, uint32_t except_iaid, time_t now) {
    for (size_t i = 0; i < g_n; i++) {
        if (memcmp(g_l[i].ip, ip, 16) != 0 || g_l[i].deleted) continue;
        if (except_duid && g_l[i].duid_len == except_dlen && memcmp(g_l[i].duid, except_duid, except_dlen) == 0 &&
            g_l[i].iaid == except_iaid && g_l[i].state != ST6_DECLINED) continue;
        if (g_l[i].is_static) return 1;
        if (g_l[i].state == ST6_DECLINED || g_l[i].expires > now) return 1;
    }
    return 0;
}

static int choose_ip(const uint8_t *duid, uint8_t dlen, uint32_t iaid, const uint8_t *requested, time_t now, uint8_t out[16]) {
    for (size_t i = 0; i < g_n; i++)                               /* 1. reservation */
        if (g_l[i].is_static && !g_l[i].deleted && g_l[i].duid_len == dlen && memcmp(g_l[i].duid, duid, dlen) == 0 && g_l[i].iaid == iaid) {
            memcpy(out, g_l[i].ip, 16); return 1;
        }
    zh_lease6_t *cur = find(duid, dlen, iaid);                      /* 2. what they already have */
    if (cur && cur->expires > now && in_pool(host_id_of(cur->ip))) { memcpy(out, cur->ip, 16); return 1; }
    if (requested && in_pool(host_id_of(requested)) && !ip_taken(requested, duid, dlen, iaid, now)) { memcpy(out, requested, 16); return 1; }
    for (uint64_t h = g_slice_start; h <= g_slice_end; h++) {        /* 3. first free, in THIS node's cluster slice */
        uint8_t cand[16];
        ip_of_host_id(h, cand);
        if (memcmp(cand, g_dns6, 16) == 0) continue;                 /* never hand out the server's own address */
        if (!ip_taken(cand, duid, dlen, iaid, now)) { memcpy(out, cand, 16); return 1; }
    }
    return 0;
}

/* ---- packet I/O ------------------------------------------------------------ */

typedef struct {
    uint8_t  duid[ZH_DUID_MAX]; uint8_t duid_len;
    uint32_t iaid;
    uint8_t  have_ia, have_addr;
    uint8_t  req_addr[16];
    char     host[64];
} opts6_t;

static int get_opt(const uint8_t *p, size_t n, size_t off, uint16_t *code, uint16_t *olen, size_t *odata) {
    if (off + 4 > n) return 0;
    *code = (uint16_t)((p[off] << 8) | p[off + 1]);
    *olen = (uint16_t)((p[off + 2] << 8) | p[off + 3]);
    *odata = off + 4;
    return (*odata + *olen <= n) ? 1 : 0;
}

static void parse_fqdn(const uint8_t *d, uint16_t len, char *out, size_t cap) {
    if (len < 2) return;                 /* flags(1) + at least one length byte */
    size_t i = 1;                        /* skip flags octet */
    uint8_t ll = d[i++];
    if (ll == 0 || i + ll > len) return;
    clean_host(out, cap, (const char *)d + i, ll);
}

static void parse_opts6(const uint8_t *p, size_t n, opts6_t *o) {
    memset(o, 0, sizeof(*o));
    size_t off = 4;                      /* msg-type(1) + xid(3) */
    uint16_t code, olen; size_t odata;
    while (get_opt(p, n, off, &code, &olen, &odata)) {
        if (code == OPT_CLIENTID && olen <= ZH_DUID_MAX) { memcpy(o->duid, p + odata, olen); o->duid_len = (uint8_t)olen; }
        else if (code == OPT_IA_NA && olen >= 12) {
            o->have_ia = 1;
            o->iaid = (uint32_t)((p[odata] << 24) | (p[odata + 1] << 16) | (p[odata + 2] << 8) | p[odata + 3]);
            size_t sub = odata + 12, send = odata + olen;           /* skip IAID, T1, T2 */
            uint16_t sc, sl; size_t sd;
            while (sub < send && get_opt(p, send, sub, &sc, &sl, &sd)) {
                if (sc == OPT_IAADDR && sl >= 16) { memcpy(o->req_addr, p + sd, 16); o->have_addr = 1; }
                sub = sd + sl;
            }
        } else if (code == OPT_CLIENT_FQDN) {
            parse_fqdn(p + odata, olen, o->host, sizeof(o->host));
        }
        off = odata + olen;
    }
}

static size_t put_opt(uint8_t *b, size_t o, uint16_t code, const void *v, uint16_t l) {
    b[o++] = (uint8_t)(code >> 8); b[o++] = (uint8_t)code;
    b[o++] = (uint8_t)(l >> 8); b[o++] = (uint8_t)l;
    if (l) memcpy(b + o, v, l);
    return o + l;
}

static size_t put_status(uint8_t *b, size_t o, uint16_t code) {
    uint8_t v[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    return put_opt(b, o, OPT_STATUS_CODE, v, 2);
}

/* Builds an ADVERTISE/REPLY. `ip`==NULL means "no address, status only"
 * (NoAddrsAvail / NoBinding), used when the pool is exhausted or a
 * RENEW/REBIND/CONFIRM/RELEASE refers to a binding we don't recognize. */
static void reply6(const uint8_t *req, const struct sockaddr_in6 *from, int type,
                   const opts6_t *o, const uint8_t ip[16], int status) {
    uint8_t b[600];
    size_t out = 0;
    b[out++] = (uint8_t)type;
    memcpy(b + out, req + 1, 3); out += 3;            /* echo transaction-id */

    out = put_opt(b, out, OPT_CLIENTID, o->duid, o->duid_len);
    out = put_opt(b, out, OPT_SERVERID, g_duid, g_duid_len);

    uint8_t ia[128];                                    /* bytes 0-3 IAID, 4-7 T1, 8-11 T2, then sub-options */
    uint32_t t1 = htonl(g_lease_s / 2), t2 = htonl(g_lease_s / 8 * 7);
    memcpy(ia + 4, &t1, 4); memcpy(ia + 8, &t2, 4);
    size_t io = 12;
    if (ip) {
        uint32_t pl = htonl(g_lease_s / 2), vl = htonl(g_lease_s);
        uint8_t addr_opt[24];
        memcpy(addr_opt, ip, 16);
        memcpy(addr_opt + 16, &pl, 4);
        memcpy(addr_opt + 20, &vl, 4);
        io = put_opt(ia, io, OPT_IAADDR, addr_opt, 24);
    } else {
        io = put_status(ia, io, status);
    }
    uint32_t iaid_n = htonl(o->iaid);
    memcpy(ia, &iaid_n, 4);
    out = put_opt(b, out, OPT_IA_NA, ia, (uint16_t)io);

    out = put_opt(b, out, OPT_DNS_SERVERS, g_dns6, 16);
    out = put_opt(b, out, OPT_DOMAIN_LIST, g_domain, (uint16_t)strlen(g_domain));

    struct sockaddr_in6 to = *from;
    to.sin6_port = htons(g_cport);
    (void)sendto(g_fd, b, out, 0, (struct sockaddr *)&to, sizeof(to));
}

static void handle6(const uint8_t *p, size_t n, const struct sockaddr_in6 *from) {
    if (n < 4 || p[0] == 0) return;
    opts6_t o;
    parse_opts6(p, n, &o);
    if (o.duid_len == 0) return;
    time_t now = time(NULL);
    int msgtype = p[0];

    switch (msgtype) {
    case DH6_SOLICIT: {
        if (!o.have_ia) return;
        uint8_t ip[16];
        int ok = choose_ip(o.duid, o.duid_len, o.iaid, o.have_addr ? o.req_addr : NULL, now, ip);
        if (!ok) { reply6(p, from, DH6_ADVERTISE, &o, NULL, DH6STAT_NOADDRSAVAIL); return; }
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        if (!l) l = alloc_entry();
        if (!l) return;
        if (!l->is_static) {
            memset(l, 0, sizeof(*l));
            memcpy(l->duid, o.duid, o.duid_len); l->duid_len = o.duid_len;
            l->iaid = o.iaid;
            l->state = ST6_OFFERED;
            l->expires = now + OFFER_HOLD_S6;
            if (o.host[0]) snprintf(l->host, sizeof(l->host), "%s", o.host);
            memcpy(l->ip, ip, 16);
        }
        reply6(p, from, DH6_ADVERTISE, &o, l->ip, DH6STAT_SUCCESS);
        break;
    }
    case DH6_REQUEST: {
        if (!o.have_ia || !o.have_addr) return;
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        int ok = 0;
        if (l && l->is_static) ok = memcmp(o.req_addr, l->ip, 16) == 0;
        else if (l && memcmp(o.req_addr, l->ip, 16) == 0) ok = 1;
        else if (in_pool(host_id_of(o.req_addr)) && !ip_taken(o.req_addr, o.duid, o.duid_len, o.iaid, now)) ok = 1;
        if (!ok) { reply6(p, from, DH6_REPLY, &o, NULL, DH6STAT_NOADDRSAVAIL); break; }
        if (l && l->is_static) {
            const char *host = (!l->host[0] && o.host[0]) ? o.host : l->host;
            zh_dhcp6_lease_merge(o.duid, o.duid_len, o.iaid, o.req_addr, 0, ST6_LEASED, 1, host, 0, 0, 0);
        } else {
            const char *host = o.host[0] ? o.host : (l ? l->host : "");
            zh_dhcp6_lease_merge(o.duid, o.duid_len, o.iaid, o.req_addr, now + g_lease_s, ST6_LEASED, 0, host, 0, 0, 0);
        }
        reply6(p, from, DH6_REPLY, &o, o.req_addr, DH6STAT_SUCCESS);
        break;
    }
    case DH6_RENEW:
    case DH6_REBIND: {
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        if (!l) { reply6(p, from, DH6_REPLY, &o, NULL, DH6STAT_NOBINDING); break; }
        zh_dhcp6_lease_merge(o.duid, o.duid_len, o.iaid, l->ip, l->is_static ? 0 : now + g_lease_s,
                             ST6_LEASED, l->is_static, l->host, 0, 0, 0);
        reply6(p, from, DH6_REPLY, &o, l->ip, DH6STAT_SUCCESS);
        break;
    }
    case DH6_CONFIRM: {
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        int ok = l && o.have_addr && memcmp(l->ip, o.req_addr, 16) == 0 && (l->is_static || l->expires > now);
        reply6(p, from, DH6_REPLY, &o, ok ? o.req_addr : NULL, ok ? DH6STAT_SUCCESS : DH6STAT_NOBINDING);
        break;
    }
    case DH6_RELEASE: {
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        if (l && !l->is_static && o.have_addr && memcmp(l->ip, o.req_addr, 16) == 0)
            zh_dhcp6_lease_merge(o.duid, o.duid_len, o.iaid, l->ip, now, ST6_LEASED, 0, l->host, 0, 1, 0);
        reply6(p, from, DH6_REPLY, &o, NULL, DH6STAT_SUCCESS);
        break;
    }
    case DH6_DECLINE: {
        if (!o.have_addr) break;
        zh_lease6_t *l = find(o.duid, o.duid_len, o.iaid);
        if (l && !l->is_static) { l->deleted = 1; l->mtime_ms = zh_wall_ms(); g_dirty = 1; }
        zh_lease6_t *d = alloc_entry();
        if (d) { memset(d, 0, sizeof(*d)); memcpy(d->ip, o.req_addr, 16); d->state = ST6_DECLINED; d->expires = now + DECLINE_S6; g_dirty = 1; }
        reply6(p, from, DH6_REPLY, &o, NULL, DH6STAT_SUCCESS);
        break;
    }
    case DH6_INFORMATION_REQUEST: {
        uint8_t b[300]; size_t out = 0;
        b[out++] = (uint8_t)DH6_REPLY; memcpy(b + out, p + 1, 3); out += 3;
        out = put_opt(b, out, OPT_CLIENTID, o.duid, o.duid_len);
        out = put_opt(b, out, OPT_SERVERID, g_duid, g_duid_len);
        out = put_opt(b, out, OPT_DNS_SERVERS, g_dns6, 16);
        out = put_opt(b, out, OPT_DOMAIN_LIST, g_domain, (uint16_t)strlen(g_domain));
        struct sockaddr_in6 to = *from; to.sin6_port = htons(g_cport);
        (void)sendto(g_fd, b, out, 0, (struct sockaddr *)&to, sizeof(to));
        break;
    }
    default: break;
    }
}

/* ---- lifecycle --------------------------------------------------------------- */

static const char *envs(const char *k, const char *d) { const char *v = getenv(k); return (v && *v) ? v : d; }

static void load_duid(void) {
    char p[300];
    path_of("dhcp6.duid", p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (f) {
        char line[64] = "";
        if (fgets(line, sizeof(line), f)) {
            size_t n = strlen(line);
            while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
            size_t dlen;
            if (zh_parse_hex(line, g_duid, sizeof(g_duid), &dlen) == 0 && dlen > 0) { g_duid_len = (uint8_t)dlen; fclose(f); return; }
        }
        fclose(f);
    }
    g_duid[0] = 0x00; g_duid[1] = 0x04;              /* DUID-UUID (RFC 8415 section 11.5) */
    zh_rand(g_duid + 2, 16);
    g_duid_len = 18;
    char hex[2 * ZH_DUID_MAX + 1];
    zh_hex_str(g_duid, g_duid_len, hex, sizeof(hex));
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        if (write(fd, hex, strlen(hex)) < 0) { /* best effort */ }
        if (write(fd, "\n", 1) < 0) { /* best effort */ }
        close(fd);
    }
}

int zh_dhcp6_init(void) {
    const char *dom = envs("ZH_DHCP6_DOMAIN", ZH.domain[0] ? ZH.domain : "lan");
    snprintf(g_domain, sizeof(g_domain), "%s", dom);
    g_sport = (uint16_t)atoi(envs("ZH_DHCP6_PORT", "547"));
    g_cport = (uint16_t)atoi(envs("ZH_DHCP6_CLIENT_PORT", "546"));
    g_enabled = 0;
    load_duid();
    load_files();

    if (strcmp(envs("ZH_DHCP6", "0"), "1") != 0) return 0;

    char range[160];
    snprintf(range, sizeof(range), "%s", envs("ZH_DHCP6_RANGE", ""));
    char *comma = strchr(range, ',');
    struct in6_addr a, b;
    if (!comma) { fprintf(stderr, "[ZH] ZH_DHCP6=1 needs ZH_DHCP6_RANGE=first,last (same /64)\n"); return -1; }
    *comma = '\0';
    if (inet_pton(AF_INET6, range, &a) != 1 || inet_pton(AF_INET6, comma + 1, &b) != 1) {
        fprintf(stderr, "[ZH] bad ZH_DHCP6_RANGE\n"); return -1;
    }
    if (memcmp(a.s6_addr, b.s6_addr, 8) != 0) {
        fprintf(stderr, "[ZH] ZH_DHCP6_RANGE endpoints must share the same /64 prefix (IA_PD is out of scope)\n");
        return -1;
    }
    memcpy(g_prefix, a.s6_addr, 8);
    memset(g_prefix + 8, 0, 8);
    g_start = host_id_of(a.s6_addr);
    g_end = host_id_of(b.s6_addr);
    if (g_end < g_start || g_end - g_start >= MAX_POOL6) {
        fprintf(stderr, "[ZH] ZH_DHCP6_RANGE must be 1..%d addresses\n", MAX_POOL6);
        return -1;
    }
    const char *ifc = envs("ZH_DHCP6_IFACE", "");
    if (!*ifc) { fprintf(stderr, "[ZH] ZH_DHCP6=1 needs ZH_DHCP6_IFACE (required to join the ff02::1:2 multicast group)\n"); return -1; }
    unsigned ifidx = if_nametoindex(ifc);
    if (!ifidx) { fprintf(stderr, "[ZH] ZH_DHCP6_IFACE '%s' not found\n", ifc); return -1; }

    const char *dns = getenv("ZH_DHCP6_DNS");
    struct in6_addr dn;
    if (dns && *dns && inet_pton(AF_INET6, dns, &dn) == 1) memcpy(g_dns6, dn.s6_addr, 16);
    else if (ZH.self_addr.fam == 6) memcpy(g_dns6, ZH.self_addr.b, 16);
    else { fprintf(stderr, "[ZH] ZH_DHCP6_DNS not set and this node has no IPv6 LN_LOCAL_NODE\n"); return -1; }

    long lh = atol(envs("ZH_DHCP6_LEASE_H", "24"));
    g_lease_s = (uint32_t)((lh < 1 ? 1 : lh > 24 * 365 ? 24 * 365 : lh) * 3600);

    g_fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (g_fd < 0) { perror("[ZH] dhcp6 socket"); return -1; }
    int one = 1;
    setsockopt(g_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(g_fd, SOL_SOCKET, SO_BINDTODEVICE, ifc, (socklen_t)strlen(ifc));
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(g_sport);
    sa.sin6_addr = in6addr_any;
    if (bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        fprintf(stderr, "[ZH] cannot bind DHCPv6 port %u: %s\n", g_sport, strerror(errno));
        close(g_fd); g_fd = -1;
        return -1;
    }
    struct ipv6_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET6, "ff02::1:2", &mreq.ipv6mr_multiaddr);       /* All_DHCP_Relay_Agents_and_Servers */
    mreq.ipv6mr_interface = ifidx;
    if (setsockopt(g_fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq)) != 0)
        fprintf(stderr, "[ZH] warning: cannot join ff02::1:2 on %s (%s); only unicast/relayed DHCPv6 will work\n", ifc, strerror(errno));
    fcntl(g_fd, F_SETFL, fcntl(g_fd, F_GETFL, 0) | O_NONBLOCK);
    g_enabled = 1;
    g_slice_start = g_start; g_slice_end = g_end;
    dhcp6_recompute_scope();

    char s1[64], s2[64];
    inet_ntop(AF_INET6, &a, s1, sizeof(s1)); inet_ntop(AF_INET6, &b, s2, sizeof(s2));
    fprintf(stderr, "[ZH] DHCPv6 server on, pool %s - %s, lease %lu h, domain .%s\n", s1, s2, (unsigned long)(g_lease_s / 3600), g_domain);
    if (g_slice_member_count > 1) fprintf(stderr, "[ZH] DHCPv6 cluster split: %d member(s)\n", g_slice_member_count);
    return 0;
}

void zh_dhcp6_fill_fds(fd_set *rd, int *maxfd) {
    if (g_fd >= 0 && g_fd < FD_SETSIZE) { FD_SET(g_fd, rd); if (g_fd > *maxfd) *maxfd = g_fd; }
}

void zh_dhcp6_service(fd_set *rd) {
    if (g_fd < 0 || !FD_ISSET(g_fd, rd)) return;
    uint8_t buf[1500];
    for (int i = 0; i < 64; i++) {
        struct sockaddr_in6 from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(g_fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n < 0) break;
        handle6(buf, (size_t)n, &from);
    }
}

void zh_dhcp6_tick(time_t now) {
    for (size_t i = 0; i < g_n; i++) {
        zh_lease6_t *l = &g_l[i];
        if (!l->is_static && l->expires <= now && (l->state == ST6_OFFERED || l->state == ST6_DECLINED)) { *l = g_l[--g_n]; i--; }
    }
    if (g_dirty && now - g_last_save >= 5) save_leases();
    if (g_enabled && now - g_slice_computed_at >= zchg_GOSSIP_INTERVAL) dhcp6_recompute_scope();
}

void zh_dhcp6_info(zh_sb_t *sb) {
    char s1[64] = "", s2[64] = "", dn[64] = "";
    if (g_enabled) {
        uint8_t a[16], b[16];
        ip_of_host_id(g_start, a); ip_of_host_id(g_end, b);
        inet_ntop(AF_INET6, a, s1, sizeof(s1)); inet_ntop(AF_INET6, b, s2, sizeof(s2));
        inet_ntop(AF_INET6, g_dns6, dn, sizeof(dn));
    }
    zh_sb_printf(sb, "\"enabled\":%s,\"range_start\":\"%s\",\"range_end\":\"%s\",\"dns\":\"%s\",\"lease_hours\":%u,"
                     "\"cluster_members\":%d,\"domain\":",
                 g_enabled ? "true" : "false", s1, s2, dn, g_lease_s / 3600, g_slice_member_count);
    zh_sb_json_str(sb, g_domain);
}
