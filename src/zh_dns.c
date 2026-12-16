/*
 * zh_dns.c - the resolver. Replaces pihole-FTL / dnsmasq.
 *
 *   client --UDP/TCP (IPv4+IPv6)--> [ACL] [rate limit] [parse] [client -> group]
 *        local.hosts / DHCP leases / bogus-priv / non-FQDN -> answered locally
 *        allowlist (exact/wildcard/regex, per group)       -> skip blocking
 *        custom deny + regex + gravity (per group policy)  -> sinkhole reply
 *        cache (strand-sharded, 4-way)                     -> hit
 *        miss -> forward:
 *            UDP upstream     : async on the select loop (random source port + txid)
 *            TCP/DoT/DoH      : job on a worker thread (blocking I/O never stalls DNS)
 *          one failover retry, CNAME-chain inspection on the way back,
 *          AD bit only trusted when it arrived over a verified TLS channel.
 *
 * TCP *clients* are fully asynchronous too: a cache miss parks the connection
 * ("busy") until the upstream answers, then the next pipelined query is served.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zh_iter.h"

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

#define UP_SOCKS        8
#define PEND_MAX        2048
#define QUERY_MAX       1500
#define RESP_MAX        4096
#define TCP_MAX         64
#define UP_TIMEOUT_MS   1200
#define JOB_MAX_MS      6000
#define JOB_IO_MS       2500
#define TCP_IDLE_MS     10000
#define CACHE_WAYS      4
#define ASYNC           ((size_t)-1)

/* ========================================================================== */
/* Wire helpers                                                               */
/* ========================================================================== */

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static int skip_name(const uint8_t *m, size_t len, size_t off) {
    for (int hops = 0; off < len && hops < 128; hops++) {
        uint8_t b = m[off];
        if (b == 0) return (int)(off + 1);
        if ((b & 0xC0) == 0xC0) return off + 2 <= len ? (int)(off + 2) : -1;
        if (b & 0xC0) return -1;
        off += 1u + b;
    }
    return -1;
}

static char sanitize_char(int c) {
    c = tolower(c);
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') return (char)c;
    return '?';
}

static int read_name(const uint8_t *m, size_t len, size_t off, char *out, size_t cap) {
    size_t o = 0, next = 0;
    int jumped = 0, hops = 0;
    for (;;) {
        if (off >= len) return -1;
        uint8_t b = m[off];
        if (b == 0) { if (!jumped) next = off + 1; break; }
        if ((b & 0xC0) == 0xC0) {
            if (off + 1 >= len) return -1;
            size_t ptr = (size_t)((b & 0x3F) << 8) | m[off + 1];
            if (!jumped) { next = off + 2; jumped = 1; }
            if (++hops > 16 || ptr >= len) return -1;
            off = ptr;
            continue;
        }
        if (b & 0xC0) return -1;
        if (off + 1u + b > len) return -1;
        if (o > 0) { if (o + 1 >= cap) return -1; out[o++] = '.'; }
        if (o + b + 1 >= cap) return -1;
        for (uint8_t i = 0; i < b; i++) out[o++] = sanitize_char(m[off + 1 + i]);
        off += 1u + b;
    }
    out[o] = '\0';
    return (int)next;
}

static int encode_name(const char *name, uint8_t *out, size_t cap) {
    size_t o = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63 || o + 1 + l + 1 > cap) return -1;
        out[o++] = (uint8_t)l;
        memcpy(out + o, p, l);
        o += l;
        p += l;
        if (*p == '.') p++;
    }
    if (o + 1 > cap) return -1;
    out[o++] = 0;
    return (int)o;
}

/* ========================================================================== */
/* Query context                                                              */
/* ========================================================================== */

typedef struct {
    zh_addr_t addr;
    struct sockaddr_storage ss;
    socklen_t sl;
    int      via_tcp;
    int      reply_fd;
    int      tcp_idx;
    uint32_t tcp_gen;
} qsrc_t;

typedef struct {
    zh_addr_t client;
    int      group;
    uint16_t id;
    char     name[ZH_NAME_MAX];
    size_t   nlen;
    uint16_t qtype, qclass;
    size_t   qend;
    uint16_t udp_size;
    uint8_t  do_flag, cd, rd, has_opt;
    uint8_t  flags;
    uint64_t t_start;
} qctx_t;

/* 0 = ok, -1 = drop silently, >0 = rcode to answer with */
static int parse_query(const uint8_t *q, size_t len, qctx_t *c) {
    if (len < 12) return -1;
    uint16_t flags = rd16(q + 2);
    if (flags & 0x8000) return -1;
    c->id = rd16(q);
    c->rd = (flags & 0x0100) ? 1 : 0;
    c->cd = (flags & 0x0010) ? 1 : 0;
    if (((flags >> 11) & 0xF) != 0) return 4;
    if (rd16(q + 4) != 1) return 1;

    int off = read_name(q, len, 12, c->name, sizeof(c->name));
    if (off < 0) return 1;
    for (size_t p = 12; p < (size_t)off;) {               /* no compression pointers in a client question */
        if ((q[p] & 0xC0) != 0) return 1;
        if (q[p] == 0) break;
        p += 1u + q[p];
    }
    if ((size_t)off + 4 > len) return 1;
    c->nlen = strlen(c->name);
    c->qtype = rd16(q + off);
    c->qclass = rd16(q + off + 2);
    c->qend = (size_t)off + 4;

    c->udp_size = 512;
    c->do_flag = c->has_opt = 0;
    size_t pos = c->qend;
    uint16_t an = rd16(q + 6), ns = rd16(q + 8), ar = rd16(q + 10);
    for (unsigned i = 0; i < (unsigned)an + ns + ar && i < 32; i++) {
        int n = skip_name(q, len, pos);
        if (n < 0 || (size_t)n + 10 > len) break;
        uint16_t type = rd16(q + n);
        if (type == 41 && i >= (unsigned)an + ns) {
            uint16_t sz = rd16(q + n + 2);
            c->udp_size = sz < 512 ? 512 : (sz > 1232 ? 1232 : sz);
            c->do_flag = (q[n + 6] & 0x80) ? 1 : 0;
            c->has_opt = 1;
        }
        pos = (size_t)n + 10 + rd16(q + n + 8);
        if (pos > len) break;
    }
    c->flags = (uint8_t)(c->do_flag | (c->cd << 1));
    return 0;
}

/* ========================================================================== */
/* Reply builders                                                             */
/* ========================================================================== */

static size_t reply_header(uint8_t *out, size_t cap, const uint8_t *q, const qctx_t *c,
                           int rcode, int aa, uint16_t ancount) {
    size_t qlen = c->qend - 12;
    if (12 + qlen + 64 > cap) return 0;
    memset(out, 0, 12);
    wr16(out, c->id);
    wr16(out + 2, (uint16_t)(0x8000 | (c->rd ? 0x0100 : 0) | 0x0080 | (aa ? 0x0400 : 0) | (rcode & 0xF)));
    wr16(out + 4, 1);
    wr16(out + 6, ancount);
    memcpy(out + 12, q + 12, qlen);
    return 12 + qlen;
}

static size_t finish_opt(uint8_t *out, size_t off, const qctx_t *c) {
    if (!c->has_opt) return off;
    static const uint8_t opt[11] = { 0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    memcpy(out + off, opt, sizeof(opt));
    wr16(out + 10, 1);
    return off + sizeof(opt);
}

static size_t put_rr(uint8_t *out, size_t off, uint16_t type, uint32_t ttl, const uint8_t *rdata, size_t rdlen) {
    out[off++] = 0xC0; out[off++] = 0x0C;
    wr16(out + off, type); off += 2;
    wr16(out + off, 1); off += 2;
    wr32(out + off, ttl); off += 4;
    wr16(out + off, (uint16_t)rdlen); off += 2;
    memcpy(out + off, rdata, rdlen);
    return off + rdlen;
}

static size_t build_rcode_reply(const uint8_t *q, const qctx_t *c, uint8_t *out, size_t cap, int rcode, int aa) {
    size_t off = reply_header(out, cap, q, c, rcode, aa, 0);
    return off ? finish_opt(out, off, c) : 0;
}

static size_t build_addr_reply(const uint8_t *q, const qctx_t *c, uint8_t *out, size_t cap,
                               const zh_addr_t *a, uint32_t ttl, int aa) {
    size_t off = reply_header(out, cap, q, c, 0, aa, 1);
    if (!off) return 0;
    off = put_rr(out, off, a->fam == 6 ? 28 : 1, ttl, a->b, a->fam == 6 ? 16 : 4);
    return finish_opt(out, off, c);
}

static size_t build_block_reply(const uint8_t *q, const qctx_t *c, uint8_t *out, size_t cap) {
    if (ZH.block_mode == ZH_BLOCK_NXDOMAIN) return build_rcode_reply(q, c, out, cap, 3, 0);
    uint8_t zero[16];
    memset(zero, 0, sizeof(zero));
    if (c->qtype == 1) {
        size_t off = reply_header(out, cap, q, c, 0, 0, 1);
        if (!off) return 0;
        const uint8_t *rd = zero;
        if (ZH.block_mode == ZH_BLOCK_IP) rd = (const uint8_t *)&ZH.block_ip4;
        return finish_opt(out, put_rr(out, off, 1, 2, rd, 4), c);
    }
    if (c->qtype == 28 && (ZH.block_mode == ZH_BLOCK_NULL || ZH.block_ip6_set)) {
        size_t off = reply_header(out, cap, q, c, 0, 0, 1);
        if (!off) return 0;
        const uint8_t *rd = ZH.block_mode == ZH_BLOCK_IP ? ZH.block_ip6 : zero;
        return finish_opt(out, put_rr(out, off, 28, 2, rd, 16), c);
    }
    return build_rcode_reply(q, c, out, cap, 0, 0);          /* NODATA */
}

static size_t build_truncated(const uint8_t *q, const qctx_t *c, uint8_t *out, size_t cap) {
    size_t off = reply_header(out, cap, q, c, 0, 0, 0);
    if (!off) return 0;
    wr16(out + 2, (uint16_t)(rd16(out + 2) | 0x0200));
    return off;
}

/* ========================================================================== */
/* Cache (strand-sharded, 4-way set associative)                              */
/* ========================================================================== */

typedef struct {
    uint64_t h;
    uint8_t *blob;
    uint16_t nlen, rlen, qtype;
    uint8_t  flags, used;
    time_t   stored, expires, last;
} cslot_t;

static cslot_t *g_cache;
static size_t   g_sets;
static size_t   g_cache_used;
static uint64_t g_chits, g_cmiss;
static size_t   g_sweep_shard;

static uint64_t ckey(const char *name, size_t n, uint16_t qt, uint8_t fl) {
    uint64_t h = zchg_compute_phi_tau(name, n);
    uint64_t shard = h & 7;
    uint64_t m = h ^ ((uint64_t)qt * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)fl * 0xC2B2AE3D27D4EB4FULL);
    return (m & ~7ULL) | shard;
}

static cslot_t *cbase(uint64_t h) {
    uint64_t x = h >> 3;
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ULL; x ^= x >> 32;
    size_t set = (size_t)(x % g_sets);
    return &g_cache[(((size_t)(h & 7)) * g_sets + set) * CACHE_WAYS];
}

static void cslot_free(cslot_t *s) {
    if (s->used) { free(s->blob); memset(s, 0, sizeof(*s)); if (g_cache_used) g_cache_used--; }
}

void zh_cache_flush(void) {
    if (!g_cache) return;
    for (size_t i = 0; i < ZCHG_STRAND_COUNT * g_sets * CACHE_WAYS; i++) cslot_free(&g_cache[i]);
}

void zh_cache_stats(size_t *entries, size_t *capacity, uint64_t *hits, uint64_t *misses) {
    *entries = g_cache_used;
    *capacity = ZCHG_STRAND_COUNT * g_sets * CACHE_WAYS;
    *hits = g_chits;
    *misses = g_cmiss;
}

static void ttl_adjust(uint8_t *m, size_t len, uint32_t elapsed) {
    if (len < 12) return;
    size_t off = 12;
    for (unsigned i = 0; i < rd16(m + 4); i++) {
        int n = skip_name(m, len, off);
        if (n < 0) return;
        off = (size_t)n + 4;
    }
    unsigned total = (unsigned)rd16(m + 6) + rd16(m + 8) + rd16(m + 10);
    for (unsigned i = 0; i < total; i++) {
        int n = skip_name(m, len, off);
        if (n < 0 || (size_t)n + 10 > len) return;
        uint16_t type = rd16(m + n);
        if (type != 41) {
            uint32_t ttl = rd32(m + n + 4);
            wr32(m + n + 4, ttl > elapsed ? ttl - elapsed : 1);
        }
        off = (size_t)n + 10 + rd16(m + n + 8);
        if (off > len) return;
    }
}

static int cache_get(const qctx_t *c, uint8_t *out, size_t cap, size_t *outlen) {
    if (!g_cache) return 0;
    uint64_t h = ckey(c->name, c->nlen, c->qtype, c->flags);
    cslot_t *b = cbase(h);
    time_t now = time(NULL);
    for (int w = 0; w < CACHE_WAYS; w++) {
        cslot_t *s = &b[w];
        if (!s->used || s->h != h || s->qtype != c->qtype || s->flags != c->flags ||
            s->nlen != c->nlen || memcmp(s->blob, c->name, c->nlen) != 0) continue;
        if (s->expires <= now) { cslot_free(s); break; }
        if (s->rlen > cap) break;
        memcpy(out, s->blob + s->nlen, s->rlen);
        ttl_adjust(out, s->rlen, (uint32_t)(now - s->stored));
        s->last = now;
        *outlen = s->rlen;
        g_chits++;
        return 1;
    }
    g_cmiss++;
    return 0;
}

static uint32_t response_ttl(const uint8_t *m, size_t len, int *found) {
    uint32_t best = 0xFFFFFFFFu;
    *found = 0;
    if (len < 12) return 0;
    size_t off = 12;
    for (unsigned i = 0; i < rd16(m + 4); i++) {
        int n = skip_name(m, len, off);
        if (n < 0) return 0;
        off = (size_t)n + 4;
    }
    unsigned an = rd16(m + 6), ns = rd16(m + 8);
    for (unsigned i = 0; i < an + ns; i++) {
        int n = skip_name(m, len, off);
        if (n < 0 || (size_t)n + 10 > len) break;
        uint16_t type = rd16(m + n);
        uint32_t ttl = rd32(m + n + 4);
        uint16_t rdlen = rd16(m + n + 8);
        size_t rdoff = (size_t)n + 10;
        if (rdoff + rdlen > len) break;
        if (type == 6) {
            int a = skip_name(m, len, rdoff);
            int b = a < 0 ? -1 : skip_name(m, len, (size_t)a);
            if (b >= 0 && (size_t)b + 20 <= len) {
                uint32_t minimum = rd32(m + b + 16);
                if (minimum < ttl) ttl = minimum;
            }
        }
        if (type != 41) { if (ttl < best) best = ttl; *found = 1; }
        off = rdoff + rdlen;
    }
    return best;
}

static void cache_put(const qctx_t *c, const uint8_t *resp, size_t rlen) {
    if (!g_cache || rlen < 12 || rlen > RESP_MAX) return;
    int found;
    uint32_t ttl = response_ttl(resp, rlen, &found);
    if (!found) ttl = 60;
    if (ttl < ZH.cache_min_ttl) ttl = ZH.cache_min_ttl;
    if (ttl > ZH.cache_max_ttl) ttl = ZH.cache_max_ttl;
    if (ttl == 0) return;

    uint64_t h = ckey(c->name, c->nlen, c->qtype, c->flags);
    cslot_t *b = cbase(h);
    time_t now = time(NULL);
    cslot_t *victim = NULL;
    for (int w = 0; w < CACHE_WAYS; w++) {
        cslot_t *s = &b[w];
        if (s->used && s->h == h && s->qtype == c->qtype && s->flags == c->flags &&
            s->nlen == c->nlen && memcmp(s->blob, c->name, c->nlen) == 0) { victim = s; break; }
        if (!s->used) { if (!victim || victim->used) victim = s; continue; }
        if (s->expires <= now) { if (!victim || (victim->used && victim->expires > now)) victim = s; continue; }
        if (!victim || (victim->used && victim->expires > now && s->last < victim->last)) victim = s;
    }
    if (!victim) return;
    uint8_t *blob = (uint8_t *)malloc(c->nlen + rlen);
    if (!blob) return;
    memcpy(blob, c->name, c->nlen);
    memcpy(blob + c->nlen, resp, rlen);
    cslot_free(victim);
    victim->used = 1;
    victim->h = h;
    victim->blob = blob;
    victim->nlen = (uint16_t)c->nlen;
    victim->rlen = (uint16_t)rlen;
    victim->qtype = c->qtype;
    victim->flags = c->flags;
    victim->stored = victim->last = now;
    victim->expires = now + (time_t)ttl;
    g_cache_used++;
}

static void cache_sweep(void) {
    if (!g_cache) return;
    time_t now = time(NULL);
    size_t per = g_sets * CACHE_WAYS;
    cslot_t *base = &g_cache[g_sweep_shard * per];
    for (size_t i = 0; i < per; i++) if (base[i].used && base[i].expires <= now) cslot_free(&base[i]);
    g_sweep_shard = (g_sweep_shard + 1) % ZCHG_STRAND_COUNT;
}

/* ========================================================================== */
/* ACL + per-client rate limit                                                */
/* ========================================================================== */

typedef struct { zh_addr_t ip; uint32_t count; time_t start; } rl_t;
static rl_t g_rl[256 * 4];

static int acl_ok(const zh_addr_t *a) {
    if (ZH.open_resolver) return 1;
    for (int i = 0; i < ZH.acl_count; i++)
        if (zh_cidr_match(&ZH.acl[i], a)) return 1;
    return 0;
}

static int rate_ok(const zh_addr_t *a) {
    if (ZH.rate_limit <= 0 || zh_addr_is_loopback(a)) return 1;
    time_t now = time(NULL);
    rl_t *b = &g_rl[(zh_addr_hash(a) & 255) * 4];
    rl_t *slot = NULL;
    for (int i = 0; i < 4; i++) {
        if (zh_addr_eq(&b[i].ip, a) && b[i].start + 60 > now) { slot = &b[i]; break; }
        if (!slot && (b[i].ip.fam == 0 || b[i].start + 60 <= now)) slot = &b[i];
    }
    if (!slot) slot = &b[0];
    if (!zh_addr_eq(&slot->ip, a) || slot->start + 60 <= now) { slot->ip = *a; slot->start = now; slot->count = 0; }
    return ++slot->count <= (uint32_t)ZH.rate_limit;
}

/* ========================================================================== */
/* CNAME-chain inspection                                                     */
/* ========================================================================== */

static int cname_blocked(const qctx_t *c, const uint8_t *m, size_t len) {
    if (len < 12 || (zh_classify(c->name, c->nlen, c->group) & ZH_F_ALLOW)) return 0;
    size_t off = 12;
    for (unsigned i = 0; i < rd16(m + 4); i++) {
        int n = skip_name(m, len, off);
        if (n < 0) return 0;
        off = (size_t)n + 4;
    }
    unsigned an = rd16(m + 6);
    for (unsigned i = 0; i < an && i < 16; i++) {
        int n = skip_name(m, len, off);
        if (n < 0 || (size_t)n + 10 > len) return 0;
        uint16_t type = rd16(m + n);
        uint16_t rdlen = rd16(m + n + 8);
        size_t rdoff = (size_t)n + 10;
        if (rdoff + rdlen > len) return 0;
        if (type == 5) {
            char target[ZH_NAME_MAX];
            if (read_name(m, len, rdoff, target, sizeof(target)) >= 0) {
                uint32_t f = zh_classify(target, strlen(target), c->group);
                if (!(f & ZH_F_ALLOW) && (f & (ZH_F_DENY | ZH_F_GRAV))) return 1;
            }
        }
        off = rdoff + rdlen;
    }
    return 0;
}

/* ========================================================================== */
/* Sockets, pending table, TCP clients                                        */
/* ========================================================================== */

typedef struct { int fd; int fam; int tcp; } lsock_t;
static lsock_t g_ls[4];
static int     g_nls;
static int     g_up4[UP_SOCKS], g_up6[UP_SOCKS];
static int     g_have_up6;

typedef struct {
    uint8_t  used, sock_idx, tried, retries, in_job, fixed_dest;
    uint8_t  iter_lead, following;         /* iterative coalescing: running the job / waiting on another's */
    uint32_t follow_slot, follow_gen;      /* the leader this one waits on */
    int      up_idx;                       /* index into ZH.up[], -1 for rule / fallback copies */
    zh_upstream_t *cur;
    zh_upstream_t alt;
    uint16_t up_id;
    uint32_t gen;
    qsrc_t   src;
    qctx_t   c;
    uint64_t t_sent;
    uint16_t qlen;
    uint8_t  query[QUERY_MAX];
} pend_t;

static pend_t  *g_pend;
static int16_t *g_pidx;
static size_t   g_pend_hint;
static uint32_t g_gen;

typedef struct {
    int fd;
    uint8_t buf[2 + RESP_MAX];
    size_t len;
    uint64_t last;
    qsrc_t src;
    int busy;
    uint32_t gen;
} tcpc_t;
static tcpc_t g_tcpc[TCP_MAX];

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int pick_upstream(unsigned tried_mask) {
    int best = -1;
    for (int i = 0; i < ZH.up_count; i++) {
        if (tried_mask & (1u << i)) continue;
        if (best < 0 || ZH.up[i].ema < ZH.up[best].ema) best = i;
    }
    return best;
}

static void pend_free(pend_t *p) {
    if (p->used) g_pidx[p->up_id] = -1;
    p->used = 0;
}

static pend_t *pend_alloc(void) {
    for (size_t k = 0; k < PEND_MAX; k++) {
        size_t i = (g_pend_hint + k) % PEND_MAX;
        if (!g_pend[i].used) { g_pend_hint = i + 1; return &g_pend[i]; }
    }
    return NULL;
}

static int pend_new_id(pend_t *p) {
    for (int tries = 0; tries < 32; tries++) {
        uint16_t id = zh_rand16();
        if (g_pidx[id] < 0) { p->up_id = id; g_pidx[id] = (int16_t)(p - g_pend); return 0; }
    }
    return -1;
}

static void penalize(int up_idx) {
    if (up_idx >= 0 && up_idx < ZH_MAX_UP) {
        ZH.up[up_idx].ema = zchg_ema_update(ZH.up[up_idx].ema, 1500.0);
        ZH.up[up_idx].fail++;
    }
}

static uint32_t elapsed_ms(const qctx_t *c) {
    uint64_t d = zh_now_ms() - c->t_start;
    return d > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)d;
}

static void tcp_process(tcpc_t *t);

static void tcp_close(tcpc_t *t) {
    if (t->fd >= 0) close(t->fd);
    t->fd = -1;
    t->len = 0;
    t->busy = 0;
    t->gen++;
}

/* deliver a finished reply to whoever asked */
static void send_reply(const qsrc_t *src, const uint8_t *buf, size_t len) {
    if (!len) return;
    zh_tunnel_learn_answer(buf, len);                  /* the exit only opens addresses the sinkhole gave out */
    if (!src->via_tcp) {
        (void)sendto(src->reply_fd, buf, len, 0, (const struct sockaddr *)&src->ss, src->sl);
        return;
    }
    tcpc_t *t = &g_tcpc[src->tcp_idx];
    if (t->fd < 0 || t->gen != src->tcp_gen) return;             /* client went away */
    uint8_t frame[2 + RESP_MAX];
    if (len > RESP_MAX) return;
    wr16(frame, (uint16_t)len);
    memcpy(frame + 2, buf, len);
    if (send(t->fd, frame, len + 2, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)(len + 2)) tcp_close(t);
}

/* ========================================================================== */
/* Response completion                                                        */
/* ========================================================================== */

static size_t complete_response(qctx_t *c, const uint8_t *query, uint8_t *resp, size_t rlen,
                                size_t cap, int via_tcp, int up_idx, int authenticated) {
    if (rlen < 12) {
        size_t n = build_rcode_reply(query, c, resp, cap, 2, 0);
        zh_stats_record(&c->client, c->qtype, ZH_ST_FAILED, c->name, elapsed_ms(c), up_idx, c->group);
        return n;
    }
    wr16(resp, c->id);
    uint16_t flags = rd16(resp + 2);
    if ((flags & 0x0020) && !authenticated) {                    /* AD from an unauthenticated path is untrusted */
        flags &= (uint16_t)~0x0020;
        wr16(resp + 2, flags);
    }
    int rcode = flags & 0xF;
    int tc = (flags & 0x0200) != 0;

    const zh_group_t *g = zh_group_get(c->group);
    if (rcode == 0 && rd16(resp + 6) > 0 && zh_blocking_active() && g && g->blocking && cname_blocked(c, resp, rlen)) {
        size_t n = build_block_reply(query, c, resp, cap);
        zh_stats_record(&c->client, c->qtype, ZH_ST_CNAME, c->name, elapsed_ms(c), up_idx, c->group);
        return n;
    }
    if (!tc && (rcode == 0 || rcode == 3)) cache_put(c, resp, rlen);
    if (!via_tcp && rlen > c->udp_size) {
        size_t n = build_truncated(query, c, resp, cap);
        if (n) rlen = n;
    }
    zh_stats_record(&c->client, c->qtype, rcode == 2 ? ZH_ST_FAILED : ZH_ST_FORWARDED,
                    c->name, elapsed_ms(c), up_idx, c->group);
    return rlen;
}

/* ========================================================================== */
/* Forwarding                                                                 */
/* ========================================================================== */

static void fail_or_retry(pend_t *p);
static void launch(pend_t *p);
static void launch_iter(pend_t *p);

static void upstream_success(pend_t *p, uint8_t *resp, size_t rlen) {
    uint64_t rtt = zh_now_ms() - p->t_sent;
    if (p->up_idx >= 0) {
        ZH.up[p->up_idx].ema = zchg_ema_update(ZH.up[p->up_idx].ema, (double)rtt);
        ZH.up[p->up_idx].ok++;
    }
    size_t fl = complete_response(&p->c, p->query, resp, rlen, RESP_MAX, p->src.via_tcp, p->up_idx,
                                  p->cur->authenticated);
    send_reply(&p->src, resp, fl);
    if (p->src.via_tcp) {
        tcpc_t *t = &g_tcpc[p->src.tcp_idx];
        if (t->fd >= 0 && t->gen == p->src.tcp_gen) { t->busy = 0; pend_free(p); tcp_process(t); return; }
    }
    pend_free(p);
}

static void up_job_run(zh_job_t *j) {
    j->out_len = zh_upstream_exchange(&j->up, j->in, j->in_len, j->out, sizeof(j->out), JOB_IO_MS);
}

static int question_matches(const pend_t *p, const uint8_t *resp, size_t rlen) {
    size_t qwire = p->c.qend - 12;
    if (rlen < 12 + qwire || rd16(resp + 4) != 1) return 0;
    for (size_t i = 0; i < qwire; i++)
        if (tolower(resp[12 + i]) != tolower(p->query[12 + i])) return 0;
    return 1;
}

static void up_job_done(zh_job_t *j) {
    if (j->slot >= PEND_MAX) return;
    pend_t *p = &g_pend[j->slot];
    if (!p->used || p->gen != j->gen) return;                    /* timed out and freed meanwhile */
    p->in_job = 0;
    if (j->out_len >= 12 && rd16(j->out) == p->up_id && (rd16(j->out + 2) & 0x8000) &&
        question_matches(p, j->out, (size_t)j->out_len)) {
        upstream_success(p, j->out, (size_t)j->out_len);
        return;
    }
    fail_or_retry(p);
}

static void launch(pend_t *p) {
    zh_upstream_t *u = p->cur;
    if (u->proto == ZH_UP_UDP) {
        int fam6 = u->addr.fam == 6;
        if (fam6 && !g_have_up6) { fail_or_retry(p); return; }
        p->sock_idx = (uint8_t)(zh_rand16() % UP_SOCKS);
        uint8_t buf[QUERY_MAX];
        memcpy(buf, p->query, p->qlen);
        wr16(buf, p->up_id);
        struct sockaddr_storage ss;
        socklen_t sl = zh_addr_to_sa(&u->addr, u->port, &ss);
        p->in_job = 0;
        p->t_sent = zh_now_ms();
        (void)sendto(fam6 ? g_up6[p->sock_idx] : g_up4[p->sock_idx], buf, p->qlen, 0, (struct sockaddr *)&ss, sl);
        if (p->up_idx >= 0) ZH.up[p->up_idx].sent++;
        return;
    }
    zh_job_t *j = (zh_job_t *)calloc(1, sizeof(*j));
    if (!j) { fail_or_retry(p); return; }
    j->run = up_job_run;
    j->done = up_job_done;
    j->up = *u;
    memcpy(j->in, p->query, p->qlen);
    wr16(j->in, p->up_id);
    j->in_len = p->qlen;
    j->slot = (uint32_t)(p - g_pend);
    j->gen = p->gen;
    p->in_job = 1;
    p->t_sent = zh_now_ms();
    j->deadline_ms = p->t_sent + JOB_MAX_MS;
    if (p->up_idx >= 0) ZH.up[p->up_idx].sent++;
    if (zh_worker_submit(j) != 0) { free(j); p->in_job = 0; fail_or_retry(p); }
}

/* ---- Phase 1/2: root-hints iterative resolution, off the main thread ----
 * zh_iterative_resolve() blocks on UDP/TCP I/O across up to ZH_ITER_MAX_HOPS
 * hops, so it runs as a worker job exactly like a TCP/DoT upstream job.
 * Unlike those, the reply it builds already carries the CLIENT's original
 * transaction ID (it never gets rewritten the way launch() rewrites it to
 * p->up_id for UDP forwarding), so the match check below is against
 * p->c.id, not p->up_id. zh_dns_tick()'s JOB_MAX_MS still applies here: a
 * resolution that outruns it gets SERVFAILed to the client while the
 * worker thread quietly finishes and its result is discarded (same
 * stale-job handling as up_job_done, via the gen check).
 *
 * j->ctx carries the one bit decided at launch time (does this query want
 * DNSSEC at all - ZH.dnssec_enabled and the client's own DO bit) out to
 * the worker and the two bits only DNSSEC validation can produce (proven
 * authentic / proven bogus) back to the main thread. */
typedef struct { int want_dnssec, ad, bogus; } iter_ctx_t;

static void iter_job_run(zh_job_t *j) {
    iter_ctx_t *ic = (iter_ctx_t *)j->ctx;
    int n = ic->want_dnssec
          ? zh_iterative_resolve_dnssec(j->in, j->in_len, j->out, sizeof(j->out), &ic->ad, &ic->bogus)
          : zh_iterative_resolve(j->in, j->in_len, j->out, sizeof(j->out));
    j->out_len = n > 0 ? n : -1;
}

/* SERVFAIL this one pending query directly, with no forwarder fallback -
 * used for both an explicitly-bogus DNSSEC answer and (see iter_job_done)
 * an outright iterative-resolution failure under DNSSEC, so neither case
 * can quietly degrade into an unvalidated answer from whatever forwarder
 * happens to still be configured. */
static void iter_servfail(pend_t *p) {
    uint8_t out[512];
    size_t n = build_rcode_reply(p->query, &p->c, out, sizeof(out), 2, 0);
    zh_stats_record(&p->c.client, p->c.qtype, ZH_ST_FAILED, p->c.name, elapsed_ms(&p->c), -1, p->c.group);
    send_reply(&p->src, out, n);
    if (p->src.via_tcp) {
        tcpc_t *t = &g_tcpc[p->src.tcp_idx];
        if (t->fd >= 0 && t->gen == p->src.tcp_gen) { t->busy = 0; pend_free(p); tcp_process(t); return; }
    }
    pend_free(p);
}

/* Answer every query that was coalesced onto this job (see launch_iter)
 * with the leader's result, each under its own ID, question spelling and
 * AD rule. Runs before the leader's own handling, and even when the leader
 * itself already timed out, since a follower may have arrived later. */
static void serve_followers(zh_job_t *j, const iter_ctx_t *ic) {
    for (size_t i = 0; i < PEND_MAX; i++) {
        pend_t *f = &g_pend[i];
        if (!f->used || !f->following || f->follow_slot != j->slot || f->follow_gen != j->gen) continue;
        f->following = 0;
        f->in_job = 0;
        if (ic->bogus) { iter_servfail(f); continue; }
        size_t qw = f->c.qend - 12;
        if (j->out_len >= 12 && (size_t)j->out_len >= 12 + qw && (size_t)j->out_len <= sizeof(j->out)) {
            uint8_t buf[sizeof(j->out)];
            memcpy(buf, j->out, (size_t)j->out_len);
            memcpy(buf + 12, f->query + 12, qw);                  /* same name, this client's case */
            wr16(buf, f->c.id);
            buf[3] &= (uint8_t)~0x20;
            if (ic->ad && (f->c.do_flag || (f->query[3] & 0x20))) { buf[3] |= 0x20; f->alt.authenticated = 1; }
            upstream_success(f, buf, (size_t)j->out_len);
            continue;
        }
        if (ic->want_dnssec) iter_servfail(f); else fail_or_retry(f);
    }
}

static void iter_job_done(zh_job_t *j) {
    iter_ctx_t *ic = (iter_ctx_t *)j->ctx;
    if (j->slot >= PEND_MAX) { free(ic); return; }
    pend_t *p = &g_pend[j->slot];
    int live = p->used && p->gen == j->gen;
    if (live) p->iter_lead = 0;                                   /* no new followers onto a finished job */
    serve_followers(j, ic);
    if (!live) { free(ic); return; }                              /* timed out and freed meanwhile */
    p->in_job = 0;

    if (ic->bogus) {                      /* DNSSEC material was present and did not check out: never serve it */
        free(ic);
        iter_servfail(p);
        return;
    }
    if (j->out_len >= 12 && rd16(j->out) == p->c.id && question_matches(p, j->out, (size_t)j->out_len)) {
        /* AD only to a client that signalled it understands it - DO set, or
         * AD set in its own query (RFC 6840 section 5.7). Validation itself
         * happened regardless (launch_iter); this only governs the flag. */
        if (ic->ad && (p->c.do_flag || (p->query[3] & 0x20))) { j->out[3] |= 0x20; p->alt.authenticated = 1; }
        free(ic);
        upstream_success(p, j->out, (size_t)j->out_len);
        return;
    }
    /* Iterative resolution failed outright (no reachable server, hit the
     * time budget, etc) rather than returning a specific bogus answer to
     * reject. Plain root-hints mode falls back to a configured forwarder
     * here (resilience: a flaky root/TLD server shouldn't mean NXDOMAIN
     * for the client when a perfectly good forwarder is sitting right
     * there) - but when this query wanted DNSSEC, falling back would mean
     * silently answering without any validation at all whenever iterative
     * resolution merely has a bad moment, which defeats the entire point
     * of asking for it: a client that set the DO bit under "hardened"
     * DNSSEC mode is asking for a hard guarantee, not best-effort. A
     * forwarder left configured from an earlier, non-DNSSEC preset would
     * otherwise make this failure mode invisible - this closes it the
     * same way an explicitly-bogus answer already was. */
    int want_dnssec = ic->want_dnssec;
    free(ic);
    if (want_dnssec) { iter_servfail(p); return; }
    fail_or_retry(p);   /* if ZH.up_count > 0 and this was the first attempt, falls back to a forwarder */
}

static void launch_iter(pend_t *p) {
    /* Coalesce: if the same question (name, type, DO, CD) is already being
     * resolved, wait for that job instead of starting another. Stubs and
     * browsers resend a slow query every second or so, and several clients
     * ask for the same popular names at once; without this each copy took
     * its own worker, multiplying load exactly when the resolver was
     * already behind. */
    for (size_t i = 0; i < PEND_MAX; i++) {
        pend_t *q = &g_pend[i];
        if (q == p || !q->used || !q->iter_lead || !q->in_job) continue;
        if (q->c.qtype != p->c.qtype || q->c.do_flag != p->c.do_flag || q->c.cd != p->c.cd ||
            q->c.nlen != p->c.nlen || memcmp(q->c.name, p->c.name, p->c.nlen) != 0) continue;
        p->following = 1;
        p->follow_slot = (uint32_t)i;
        p->follow_gen = q->gen;
        p->in_job = 1;                                           /* zh_dns_tick times it out like a job */
        p->t_sent = zh_now_ms();
        return;
    }
    zh_job_t *j = (zh_job_t *)calloc(1, sizeof(*j));
    if (!j) { fail_or_retry(p); return; }
    iter_ctx_t *ic = (iter_ctx_t *)calloc(1, sizeof(*ic));
    if (!ic) { free(j); fail_or_retry(p); return; }
    /* Validate for EVERY client, not just those that set DO: stub
     * resolvers (Windows, Android, browsers, glibc) almost never set it,
     * and gating on it meant those clients got forged answers unchecked -
     * the opposite of what a validating resolver is for. Only an explicit
     * CD ("checking disabled", i.e. "I validate myself, give me the raw
     * data") skips it, per RFC 4035 section 3.2.2. */
    ic->want_dnssec = ZH.dnssec_enabled && !p->c.cd;
    j->ctx = ic;
    j->run = iter_job_run;
    j->done = iter_job_done;
    memcpy(j->in, p->query, p->qlen);
    j->in_len = p->qlen;
    j->slot = (uint32_t)(p - g_pend);
    j->gen = p->gen;
    p->in_job = 1;
    p->iter_lead = 1;
    p->t_sent = zh_now_ms();
    j->deadline_ms = p->t_sent + JOB_MAX_MS - 300;               /* leave time to deliver the answer */
    if (zh_worker_submit(j) != 0) { free(ic); free(j); p->in_job = 0; p->iter_lead = 0; fail_or_retry(p); }
}

static void fail_or_retry(pend_t *p) {
    penalize(p->up_idx);
    int next = (!p->fixed_dest && p->retries < 1) ? pick_upstream(p->tried) : -1;
    if (next >= 0) {
        p->retries++;
        p->up_idx = next;
        p->cur = &ZH.up[next];
        p->tried |= (uint8_t)(1u << next);
        launch(p);
        return;
    }
    uint8_t out[512];
    size_t n = build_rcode_reply(p->query, &p->c, out, sizeof(out), 2, 0);
    zh_stats_record(&p->c.client, p->c.qtype, ZH_ST_FAILED, p->c.name, elapsed_ms(&p->c), -1, p->c.group);
    send_reply(&p->src, out, n);
    if (p->src.via_tcp) {
        tcpc_t *t = &g_tcpc[p->src.tcp_idx];
        if (t->fd >= 0 && t->gen == p->src.tcp_gen) { t->busy = 0; pend_free(p); tcp_process(t); return; }
    }
    pend_free(p);
}

/* ========================================================================== */
/* Special-name helpers                                                       */
/* ========================================================================== */

static int ends_with(const char *s, size_t sl, const char *suffix) {
    size_t n = strlen(suffix);
    return sl >= n && memcmp(s + sl - n, suffix, n) == 0;
}

static int is_private_reverse(const char *name, size_t nl) {
    if (ends_with(name, nl, ".in-addr.arpa") || strcmp(name, "in-addr.arpa") == 0) {
        static const char *z[] = { "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa",
                                   "127.in-addr.arpa", "0.in-addr.arpa", NULL };
        for (int i = 0; z[i]; i++) {
            size_t zl = strlen(z[i]);
            if (nl >= zl && strcmp(name + nl - zl, z[i]) == 0 && (nl == zl || name[nl - zl - 1] == '.')) return 1;
        }
        for (int b = 16; b <= 31; b++) {
            char zone[40];
            snprintf(zone, sizeof(zone), "%d.172.in-addr.arpa", b);
            size_t zl = strlen(zone);
            if (nl >= zl && strcmp(name + nl - zl, zone) == 0 && (nl == zl || name[nl - zl - 1] == '.')) return 1;
        }
        return 0;
    }
    return ends_with(name, nl, ".d.f.ip6.arpa") || ends_with(name, nl, ".8.e.f.ip6.arpa") ||
           ends_with(name, nl, ".9.e.f.ip6.arpa") || ends_with(name, nl, ".a.e.f.ip6.arpa") ||
           ends_with(name, nl, ".b.e.f.ip6.arpa");
}

static int ptr_name_to_addr(const char *name, zh_addr_t *a) {
    memset(a, 0, sizeof(*a));
    unsigned x, y, z, w;
    char tail[32];
    if (sscanf(name, "%u.%u.%u.%u.%31s", &x, &y, &z, &w, tail) == 5 && strcmp(tail, "in-addr.arpa") == 0 &&
        x < 256 && y < 256 && z < 256 && w < 256) {
        a->fam = 4;
        a->b[0] = (uint8_t)w; a->b[1] = (uint8_t)z; a->b[2] = (uint8_t)y; a->b[3] = (uint8_t)x;
        return 1;
    }
    size_t nl = strlen(name);
    if (nl == 63 + 9 && strcmp(name + 63, ".ip6.arpa") == 0) {
        for (int i = 0; i < 32; i++) {
            char ch = name[i * 2];
            if (name[i * 2 + 1] != '.' && i != 31) return 0;
            int v = isdigit((unsigned char)ch) ? ch - '0' : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10 : -1;
            if (v < 0) return 0;
            int byte = 15 - i / 2;
            if (i % 2 == 0) a->b[byte] |= (uint8_t)v; else a->b[byte] |= (uint8_t)(v << 4);
        }
        a->fam = 6;
        return 1;
    }
    return 0;
}

/* ========================================================================== */
/* The decision pipeline                                                      */
/* ========================================================================== */

static size_t handle_query(const uint8_t *q, size_t qlen, const qsrc_t *src, uint8_t *out, size_t cap) {
    if (!acl_ok(&src->addr)) { ZS.refused++; return 0; }
    if (!rate_ok(&src->addr)) {
        ZS.rate_limited++;
        if (qlen >= 12 && cap >= 12) {
            memset(out, 0, 12);
            memcpy(out, q, 2);
            wr16(out + 2, (uint16_t)(0x8000 | (rd16(q + 2) & 0x0100) | 0x0080 | 5));
            return 12;
        }
        return 0;
    }

    qctx_t c;
    memset(&c, 0, sizeof(c));
    c.client = src->addr;
    c.t_start = zh_now_ms();
    int pr = parse_query(q, qlen, &c);
    if (pr < 0) return 0;
    if (pr > 0) {
        if (cap < 12) return 0;
        memset(out, 0, 12);
        memcpy(out, q, 2);
        wr16(out + 2, (uint16_t)(0x8000 | 0x0080 | pr));
        return 12;
    }
    c.group = zh_group_of(&src->addr);
    const zh_group_t *grp = zh_group_get(c.group);
    int block_on = zh_blocking_active() && grp && grp->blocking;

    #define FIN(n_, status_) do { zh_stats_record(&c.client, c.qtype, (status_), c.name, elapsed_ms(&c), -1, c.group); return (n_); } while (0)

    if (c.qclass != 1) FIN(build_rcode_reply(q, &c, out, cap, 5, 0), ZH_ST_REFUSED);

    /* --- local data ------------------------------------------------------ */
    zh_addr_t la;
    int lr = zh_local_query(c.name, c.qtype, &la);
    if (lr == 1) FIN(build_addr_reply(q, &c, out, cap, &la, 60, 1), ZH_ST_LOCAL);
    if (lr == 0) FIN(build_rcode_reply(q, &c, out, cap, 0, 1), ZH_ST_LOCAL);    /* name exists, no such type */
    if (c.qtype == 12) {
        zh_addr_t pa;
        char host[ZH_NAME_MAX];
        if (ptr_name_to_addr(c.name, &pa) && zh_local_ptr(&pa, host, sizeof(host))) {
            uint8_t rd[ZH_NAME_MAX + 2];
            int rl = encode_name(host, rd, sizeof(rd));
            size_t off = rl > 0 ? reply_header(out, cap, q, &c, 0, 1, 1) : 0;
            if (off) off = finish_opt(out, put_rr(out, off, 12, 60, rd, (size_t)rl), &c);
            FIN(off, ZH_ST_LOCAL);
        }
    }

    zh_addr_t fa; uint16_t fp = 0;
    int has_rule = zh_forward_rule(c.name, &fa, &fp);

    if (!has_rule) {
        if (strcmp(c.name, "use-application-dns.net") == 0 && block_on)
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);
        if (c.nlen > 0 && !strchr(c.name, '.'))
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);
        if (is_private_reverse(c.name, c.nlen))
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);
    }

    /* ZH_AAAA=0: no IPv6 answers, so a client keeps to IPv4 and cannot reach around a gateway that carries IPv4 only. */
    if (ZH.aaaa_off && c.qtype == 28) FIN(build_rcode_reply(q, &c, out, cap, 0, 0), ZH_ST_SPECIAL);

    /* --- blocking (per group) ------------------------------------------- */
    if (block_on && c.nlen > 0) {
        uint32_t f = zh_classify(c.name, c.nlen, c.group);
        if (!(f & ZH_F_ALLOW)) {
            if (f & ZH_F_DENY) FIN(build_block_reply(q, &c, out, cap), ZH_ST_DENYLIST);
            if (f & ZH_F_GRAV) FIN(build_block_reply(q, &c, out, cap), ZH_ST_GRAVITY);
        }
    }

    /* --- cache ---------------------------------------------------------- */
    size_t clen = 0;
    if (cache_get(&c, out, cap, &clen)) {
        wr16(out, c.id);
        if (clen >= c.qend) memcpy(out + 12, q + 12, c.qend - 12);   /* echo this client's question spelling (0x20) */
        if (!src->via_tcp && clen > c.udp_size) clen = build_truncated(q, &c, out, cap);
        FIN(clen, ZH_ST_CACHED);
    }

    /* --- forward -------------------------------------------------------- */
    if (qlen > QUERY_MAX) return 0;
    pend_t *p = pend_alloc();
    if (!p || (!ZH.iter_mode && ZH.up_count == 0))
        FIN(build_rcode_reply(q, &c, out, cap, 2, 0), ZH_ST_FAILED);
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->gen = ++g_gen;
    p->src = *src;
    p->c = c;
    p->qlen = (uint16_t)qlen;
    memcpy(p->query, q, qlen);
    if (!has_rule && ZH.iter_mode) {
        p->up_idx = -1;
        p->cur = &p->alt;                      /* zeroed: authenticated = 0, no AD-bit trust */
        if (pend_new_id(p) != 0) { p->used = 0; FIN(build_rcode_reply(q, &c, out, cap, 2, 0), ZH_ST_FAILED); }
        if (src->via_tcp) g_tcpc[src->tcp_idx].busy = 1;
        launch_iter(p);
        return ASYNC;
    }
    if (has_rule) {
        p->fixed_dest = 1;
        p->up_idx = -1;
        memset(&p->alt, 0, sizeof(p->alt));
        p->alt.proto = ZH_UP_UDP;
        p->alt.addr = fa;
        p->alt.port = fp;
        p->cur = &p->alt;
    } else {
        int ui = pick_upstream(0);
        p->up_idx = ui;
        p->tried = (uint8_t)(1u << ui);
        p->cur = &ZH.up[ui];
    }
    if (pend_new_id(p) != 0) { p->used = 0; FIN(build_rcode_reply(q, &c, out, cap, 2, 0), ZH_ST_FAILED); }
    if (src->via_tcp) g_tcpc[src->tcp_idx].busy = 1;
    launch(p);
    return ASYNC;
    #undef FIN
}

/* ========================================================================== */
/* Event loop hooks                                                           */
/* ========================================================================== */

static void on_upstream_readable(int fd, int sock_idx, int fam) {
    uint8_t buf[RESP_MAX];
    for (int burst = 0; burst < 64; burst++) {
        struct sockaddr_storage src;
        socklen_t sl = sizeof(src);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&src, &sl);
        if (n < 0) return;
        if (n < 12) continue;
        uint16_t id = rd16(buf);
        int16_t slot = g_pidx[id];
        if (slot < 0) continue;
        pend_t *p = &g_pend[slot];
        if (!p->used || p->in_job || p->sock_idx != sock_idx || p->cur->proto != ZH_UP_UDP) continue;
        if ((p->cur->addr.fam == 6) != (fam == 6)) continue;
        zh_addr_t sa;
        zh_addr_from_sa((struct sockaddr *)&src, &sa);
        uint16_t sport = src.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&src)->sin6_port)
                                                   : ntohs(((struct sockaddr_in *)&src)->sin_port);
        if (!zh_addr_eq(&sa, &p->cur->addr) || sport != p->cur->port) continue;
        if (!(rd16(buf + 2) & 0x8000)) continue;
        if (!question_matches(p, buf, (size_t)n)) continue;

        if ((rd16(buf + 2) & 0x0200) && p->src.via_tcp) {             /* truncated: a TCP client needs the full answer */
            p->alt = *p->cur;
            p->alt.proto = ZH_UP_TCP;
            p->cur = &p->alt;
            launch(p);
            continue;
        }
        upstream_success(p, buf, (size_t)n);
    }
}

static void tcp_process(tcpc_t *t) {
    while (t->fd >= 0 && !t->busy && t->len >= 2) {
        size_t ml = rd16(t->buf);
        if (ml < 12 || ml > RESP_MAX) { tcp_close(t); return; }
        if (t->len < 2 + ml) break;
        /* take the message out of the buffer BEFORE handling it: a synchronous
         * failure path may re-enter tcp_process() */
        uint8_t msg[RESP_MAX], resp[RESP_MAX];
        memcpy(msg, t->buf + 2, ml);
        memmove(t->buf, t->buf + 2 + ml, t->len - 2 - ml);
        t->len -= 2 + ml;
        t->src.tcp_gen = t->gen;
        size_t n = handle_query(msg, ml, &t->src, resp, sizeof(resp));
        if (n != ASYNC && n > 0) send_reply(&t->src, resp, n);
    }
}

static void on_tcp_client(tcpc_t *t) {
    if (t->len >= sizeof(t->buf)) { tcp_close(t); return; }
    ssize_t r = recv(t->fd, t->buf + t->len, sizeof(t->buf) - t->len, MSG_DONTWAIT);
    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) { tcp_close(t); return; }
    if (r < 0) return;
    t->len += (size_t)r;
    t->last = zh_now_ms();
    tcp_process(t);
}

void zh_dns_fill_fds(fd_set *rd, int *maxfd) {
    #define ADD(fd_) do { if ((fd_) >= 0 && (fd_) < FD_SETSIZE) { FD_SET((fd_), rd); if ((fd_) > *maxfd) *maxfd = (fd_); } } while (0)
    for (int i = 0; i < g_nls; i++) ADD(g_ls[i].fd);
    for (int i = 0; i < UP_SOCKS; i++) { ADD(g_up4[i]); if (g_have_up6) ADD(g_up6[i]); }
    for (int i = 0; i < TCP_MAX; i++) ADD(g_tcpc[i].fd);
    int efd = zh_worker_efd();
    ADD(efd);
    #undef ADD
}

void zh_dns_service(fd_set *rd) {
    for (int li = 0; li < g_nls; li++) {
        lsock_t *l = &g_ls[li];
        if (!FD_ISSET(l->fd, rd)) continue;
        if (!l->tcp) {
            uint8_t in[RESP_MAX], out[RESP_MAX];
            for (int burst = 0; burst < 128; burst++) {
                qsrc_t src;
                memset(&src, 0, sizeof(src));
                src.sl = sizeof(src.ss);
                ssize_t n = recvfrom(l->fd, in, sizeof(in), MSG_DONTWAIT, (struct sockaddr *)&src.ss, &src.sl);
                if (n < 0) break;
                zh_addr_from_sa((struct sockaddr *)&src.ss, &src.addr);
                src.reply_fd = l->fd;
                size_t rl = handle_query(in, (size_t)n, &src, out, sizeof(out));
                if (rl != ASYNC && rl > 0) send_reply(&src, out, rl);
            }
        } else {
            for (int burst = 0; burst < 16; burst++) {
                struct sockaddr_storage ss;
                socklen_t sl = sizeof(ss);
                int fd = accept4(l->fd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK);
                if (fd < 0) break;
                zh_addr_t a;
                zh_addr_from_sa((struct sockaddr *)&ss, &a);
                tcpc_t *slot = NULL;
                for (int i = 0; i < TCP_MAX; i++) if (g_tcpc[i].fd < 0) { slot = &g_tcpc[i]; break; }
                if (!slot || fd >= FD_SETSIZE || !acl_ok(&a)) { close(fd); continue; }
                slot->fd = fd;
                slot->len = 0;
                slot->busy = 0;
                slot->last = zh_now_ms();
                memset(&slot->src, 0, sizeof(slot->src));
                slot->src.addr = a;
                slot->src.ss = ss;
                slot->src.sl = sl;
                slot->src.via_tcp = 1;
                slot->src.tcp_idx = (int)(slot - g_tcpc);
                slot->src.tcp_gen = slot->gen;
            }
        }
    }
    for (int i = 0; i < UP_SOCKS; i++) {
        if (FD_ISSET(g_up4[i], rd)) on_upstream_readable(g_up4[i], i, 4);
        if (g_have_up6 && FD_ISSET(g_up6[i], rd)) on_upstream_readable(g_up6[i], i, 6);
    }
    for (int i = 0; i < TCP_MAX; i++)
        if (g_tcpc[i].fd >= 0 && FD_ISSET(g_tcpc[i].fd, rd)) on_tcp_client(&g_tcpc[i]);
}

void zh_dns_tick(uint64_t now) {
    for (size_t i = 0; i < PEND_MAX; i++) {
        pend_t *p = &g_pend[i];
        if (!p->used) continue;
        if (p->in_job) {
            if (now - p->t_sent < JOB_MAX_MS) continue;
            p->in_job = 0;
            p->retries = 1;                                              /* a stuck job is final */
            fail_or_retry(p);
            continue;
        }
        if (now - p->t_sent < UP_TIMEOUT_MS) continue;
        fail_or_retry(p);
    }
    for (int i = 0; i < TCP_MAX; i++)
        if (g_tcpc[i].fd >= 0 && !g_tcpc[i].busy && now - g_tcpc[i].last > TCP_IDLE_MS) tcp_close(&g_tcpc[i]);

    static uint64_t last_sweep;
    if (now - last_sweep >= 1000) { last_sweep = now; cache_sweep(); }
}

static int bind_listener(int fam, int tcp, const char *bind_str) {
    zh_addr_t ba;
    if (zh_addr_parse(bind_str, &ba) != 0 || ba.fam != (fam == AF_INET ? 4 : 6)) {
        fprintf(stderr, "[ZH] bad DNS bind address '%s'\n", bind_str);
        return -1;
    }
    int fd = socket(fam, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0) { fprintf(stderr, "[ZH] %s%s socket: %s\n", tcp ? "tcp" : "udp", fam == AF_INET6 ? "6" : "4", strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (fam == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    if (!tcp) { int rb = 1 << 20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb)); }
    struct sockaddr_storage ss;
    socklen_t sl = zh_addr_to_sa(&ba, ZH.dns_port, &ss);
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0 || (tcp && listen(fd, 64) != 0)) {
        fprintf(stderr, "[ZH] cannot bind %s %s port %u: %s%s\n", tcp ? "TCP" : "UDP", bind_str, ZH.dns_port,
                strerror(errno),
                (errno == EACCES && ZH.dns_port < 1024) ? " (ports below 1024 need root or CAP_NET_BIND_SERVICE; set ZH_DNS_PORT)" : "");
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

int zh_dns_init(void) {
    for (int i = 0; i < UP_SOCKS; i++) g_up4[i] = g_up6[i] = -1;
    for (int i = 0; i < TCP_MAX; i++) g_tcpc[i].fd = -1;

    g_pend = (pend_t *)calloc(PEND_MAX, sizeof(pend_t));
    g_pidx = (int16_t *)malloc(65536 * sizeof(int16_t));
    if (!g_pend || !g_pidx) return -1;
    for (int i = 0; i < 65536; i++) g_pidx[i] = -1;

    size_t entries = ZH.cache_entries < 256 ? 256 : ZH.cache_entries;
    g_sets = entries / (ZCHG_STRAND_COUNT * CACHE_WAYS);
    if (g_sets < 1) g_sets = 1;
    g_cache = (cslot_t *)calloc(ZCHG_STRAND_COUNT * g_sets * CACHE_WAYS, sizeof(cslot_t));
    if (!g_cache) return -1;

    if (ZH.dns_bind4[0]) {
        int u = bind_listener(AF_INET, 0, ZH.dns_bind4), t = u >= 0 ? bind_listener(AF_INET, 1, ZH.dns_bind4) : -1;
        if (u < 0 || t < 0) return -1;                                    /* IPv4 is mandatory */
        g_ls[g_nls++] = (lsock_t){ u, 4, 0 };
        g_ls[g_nls++] = (lsock_t){ t, 4, 1 };
    }
    if (ZH.dns_bind6[0]) {
        int u = bind_listener(AF_INET6, 0, ZH.dns_bind6), t = u >= 0 ? bind_listener(AF_INET6, 1, ZH.dns_bind6) : -1;
        if (u >= 0 && t >= 0) { g_ls[g_nls++] = (lsock_t){ u, 6, 0 }; g_ls[g_nls++] = (lsock_t){ t, 6, 1 }; }
        else { if (u >= 0) close(u); fprintf(stderr, "[ZH] IPv6 listener unavailable, continuing IPv4-only\n"); }
    }
    if (g_nls == 0) { fprintf(stderr, "[ZH] no DNS listener could be started\n"); return -1; }

    int want6 = 0;
    for (int i = 0; i < ZH.up_count; i++) if (ZH.up[i].proto == ZH_UP_UDP && ZH.up[i].addr.fam == 6) want6 = 1;
    for (int i = 0; i < UP_SOCKS; i++) {
        g_up4[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (g_up4[i] < 0) return -1;
        struct sockaddr_in any = { .sin_family = AF_INET };                /* OS picks a random ephemeral port */
        if (bind(g_up4[i], (struct sockaddr *)&any, sizeof(any)) != 0) return -1;
        set_nonblock(g_up4[i]);
    }
    if (want6) {
        g_have_up6 = 1;
        for (int i = 0; i < UP_SOCKS && g_have_up6; i++) {
            g_up6[i] = socket(AF_INET6, SOCK_DGRAM, 0);
            struct sockaddr_in6 any6 = { .sin6_family = AF_INET6 };
            if (g_up6[i] < 0 || bind(g_up6[i], (struct sockaddr *)&any6, sizeof(any6)) != 0) {
                fprintf(stderr, "[ZH] IPv6 upstream sockets unavailable; IPv6 UDP upstreams will fail over\n");
                for (int k = 0; k <= i; k++) if (g_up6[k] >= 0) { close(g_up6[k]); g_up6[k] = -1; }
                g_have_up6 = 0;
                break;
            }
            set_nonblock(g_up6[i]);
        }
    }
    return 0;
}
