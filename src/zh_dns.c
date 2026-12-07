/*
 * zh_dns.c - the resolver. Replaces pihole-FTL / dnsmasq.
 *
 *   client --UDP/TCP--> [ACL] [rate limit] [parse]
 *        local.hosts / bogus-priv / non-FQDN  -> answered locally
 *        allowlist                            -> skip blocking
 *        custom deny + gravity                -> sinkhole reply (NULL / NXDOMAIN / custom IP)
 *        cache (strand-sharded, 4-way)        -> hit
 *        miss -> async UDP forward (random source port + random txid, EMA-ranked
 *                upstreams, one failover retry), CNAME-chain inspection on the way back
 *
 * TCP clients are served inline; a TCP cache miss talks to the upstream over TCP
 * with a short blocking timeout (documented limitation, TCP DNS is rare on a LAN).
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define UP_SOCKS        8
#define PEND_MAX        2048
#define QUERY_MAX       512
#define RESP_MAX        4096
#define TCP_MAX         64
#define UP_TIMEOUT_MS   1200
#define TCP_UP_TIMEOUT  1500
#define TCP_IDLE_MS     10000
#define CACHE_WAYS      4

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

/* Returns offset after the (possibly compressed) name, or -1. */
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

/* Decode a name (following compression pointers) into a lowercase, sanitized,
 * dotted string. Returns offset after the name at its original position, or -1. */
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

/* dotted -> wire. Returns bytes written or -1. */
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
    uint32_t client;              /* network order */
    uint16_t id;
    char     name[ZH_NAME_MAX];
    size_t   nlen;
    uint16_t qtype, qclass;
    size_t   qend;                /* offset of end of question section in the query */
    uint16_t udp_size;
    uint8_t  do_flag, cd, rd, has_opt;
    uint8_t  flags;               /* cache key flags: DO | CD<<1 */
    uint64_t t_start;
} qctx_t;

/* 0 = ok, -1 = drop silently, >0 = rcode to answer with */
static int parse_query(const uint8_t *q, size_t len, qctx_t *c) {
    if (len < 12) return -1;
    uint16_t flags = rd16(q + 2);
    if (flags & 0x8000) return -1;                          /* a response, not a query */
    c->id = rd16(q);
    c->rd = (flags & 0x0100) ? 1 : 0;
    c->cd = (flags & 0x0010) ? 1 : 0;
    if (((flags >> 11) & 0xF) != 0) return 4;               /* NOTIMP */
    if (rd16(q + 4) != 1) return 1;                         /* FORMERR: exactly one question */

    int off = read_name(q, len, 12, c->name, sizeof(c->name));
    if (off < 0 || q[12] == 0xC0) return 1;
    /* compression pointers are not legal in a question's name from a client */
    for (size_t p = 12; p < (size_t)off;) {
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
            c->udp_size = sz < 512 ? 512 : (sz > 1232 ? 1232 : sz);   /* never promise more than 1232 */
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
    out[off++] = 0xC0; out[off++] = 0x0C;               /* name: pointer to the question */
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

static size_t build_block_reply(const uint8_t *q, const qctx_t *c, uint8_t *out, size_t cap) {
    if (ZH.block_mode == ZH_BLOCK_NXDOMAIN) return build_rcode_reply(q, c, out, cap, 3, 0);
    uint8_t rd[16];
    memset(rd, 0, sizeof(rd));
    if (c->qtype == 1) {
        if (ZH.block_mode == ZH_BLOCK_IP) memcpy(rd, &ZH.block_ip4, 4);
        size_t off = reply_header(out, cap, q, c, 0, 0, 1);
        if (!off) return 0;
        return finish_opt(out, put_rr(out, off, 1, 2, rd, 4), c);
    }
    if (c->qtype == 28 && ZH.block_mode == ZH_BLOCK_NULL) {
        size_t off = reply_header(out, cap, q, c, 0, 0, 1);
        if (!off) return 0;
        return finish_opt(out, put_rr(out, off, 28, 2, rd, 16), c);
    }
    return build_rcode_reply(q, c, out, cap, 0, 0);          /* NODATA for everything else */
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
    uint8_t *blob;                /* name bytes followed by response bytes */
    uint16_t nlen, rlen, qtype;
    uint8_t  flags, used;
    time_t   stored, expires, last;
} cslot_t;

static cslot_t *g_cache;
static size_t   g_sets;           /* sets per shard */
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

/* min over answer+authority TTLs; SOA contributes min(ttl, SOA.minimum) (RFC 2308) */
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
    if (!found) ttl = 60;                                  /* NODATA/NXDOMAIN without SOA */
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

typedef struct { uint32_t ip; uint32_t count; time_t start; } rl_t;
static rl_t g_rl[256 * 4];

static int acl_ok(uint32_t host_ip) {
    if (ZH.open_resolver) return 1;
    for (int i = 0; i < ZH.acl_count; i++)
        if ((host_ip & ZH.acl[i].mask) == ZH.acl[i].net) return 1;
    return 0;
}

static int rate_ok(uint32_t ip_net) {
    if (ZH.rate_limit <= 0 || (ntohl(ip_net) >> 24) == 127) return 1;
    time_t now = time(NULL);
    rl_t *b = &g_rl[((ip_net * 2654435761u) >> 24 & 255) * 4];
    rl_t *slot = NULL;
    for (int i = 0; i < 4; i++) {
        if (b[i].ip == ip_net && b[i].start + 60 > now) { slot = &b[i]; break; }
        if (!slot && (b[i].ip == 0 || b[i].start + 60 <= now)) slot = &b[i];
    }
    if (!slot) slot = &b[0];
    if (slot->ip != ip_net || slot->start + 60 <= now) { slot->ip = ip_net; slot->start = now; slot->count = 0; }
    return ++slot->count <= (uint32_t)ZH.rate_limit;
}

/* ========================================================================== */
/* CNAME-chain inspection                                                     */
/* ========================================================================== */

static int cname_blocked(const qctx_t *c, const uint8_t *m, size_t len) {
    if (len < 12 || (zh_classify(c->name, c->nlen) & ZH_F_ALLOW)) return 0;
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
                uint32_t f = zh_classify(target, strlen(target));
                if (!(f & ZH_F_ALLOW) && (f & (ZH_F_DENY | ZH_F_GRAV))) return 1;
            }
        }
        off = rdoff + rdlen;
    }
    return 0;
}

/* ========================================================================== */
/* Sockets and pending-forward table                                          */
/* ========================================================================== */

static int g_udp = -1, g_tcp = -1;
static int g_up[UP_SOCKS];

typedef struct {
    uint8_t  used, sock_idx, up_idx, tried;
    uint16_t up_id;
    struct sockaddr_in client, dest;
    int      fixed_dest;                      /* conditional-forward rule: no failover */
    qctx_t   c;
    uint64_t t_sent;
    uint16_t qlen;
    uint8_t  retries;
    uint8_t  query[QUERY_MAX];
} pend_t;

static pend_t  *g_pend;
static int16_t *g_pidx;
static size_t   g_pend_hint;

typedef struct { int fd; uint8_t buf[2 + RESP_MAX]; size_t len; uint64_t last; struct sockaddr_in peer; } tcpc_t;
static tcpc_t g_tcpc[TCP_MAX];

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int pick_upstream(unsigned tried_mask) {
    int best = -1;
    for (int i = 0; i < ZH.up_count; i++) {
        if (tried_mask & (1u << i)) continue;
        if (best < 0 || ZH.up_ema[i] < ZH.up_ema[best]) best = i;
    }
    return best;
}

static void send_upstream(pend_t *p) {
    uint8_t buf[QUERY_MAX];
    memcpy(buf, p->query, p->qlen);
    wr16(buf, p->up_id);
    p->sock_idx = (uint8_t)(zh_rand16() % UP_SOCKS);
    p->t_sent = zh_now_ms();
    (void)sendto(g_up[p->sock_idx], buf, p->qlen, 0, (struct sockaddr *)&p->dest, sizeof(p->dest));
    if (p->up_idx < ZH_MAX_UP) ZH.up_sent[p->up_idx]++;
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
        ZH.up_ema[up_idx] = zchg_ema_update(ZH.up_ema[up_idx], 1500.0);
        ZH.up_fail[up_idx]++;
    }
}

/* ========================================================================== */
/* Response completion                                                        */
/* ========================================================================== */

static uint32_t elapsed_ms(const qctx_t *c) {
    uint64_t d = zh_now_ms() - c->t_start;
    return d > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)d;
}

static size_t complete_response(qctx_t *c, const uint8_t *query, uint8_t *resp, size_t rlen,
                                size_t cap, int via_tcp, int up_idx) {
    if (rlen < 12) {
        size_t n = build_rcode_reply(query, c, resp, cap, 2, 0);
        zh_stats_record(c->client, c->qtype, ZH_ST_FAILED, c->name, elapsed_ms(c), up_idx);
        return n;
    }
    wr16(resp, c->id);
    uint16_t flags = rd16(resp + 2);
    int rcode = flags & 0xF;
    int tc = (flags & 0x0200) != 0;

    if (rcode == 0 && rd16(resp + 6) > 0 && zh_blocking_active() && cname_blocked(c, resp, rlen)) {
        size_t n = build_block_reply(query, c, resp, cap);
        zh_stats_record(c->client, c->qtype, ZH_ST_CNAME, c->name, elapsed_ms(c), up_idx);
        return n;
    }
    if (!tc && (rcode == 0 || rcode == 3)) cache_put(c, resp, rlen);
    if (!via_tcp && rlen > c->udp_size) {
        size_t n = build_truncated(query, c, resp, cap);
        if (n) rlen = n;
    }
    zh_stats_record(c->client, c->qtype, rcode == 2 ? ZH_ST_FAILED : ZH_ST_FORWARDED,
                    c->name, elapsed_ms(c), up_idx);
    return rlen;
}

/* ========================================================================== */
/* Blocking TCP upstream exchange (TCP clients only)                          */
/* ========================================================================== */

static int wait_fd(int fd, short ev, int ms) {
    struct pollfd p = { .fd = fd, .events = ev };
    int r;
    do { r = poll(&p, 1, ms); } while (r < 0 && errno == EINTR);
    return r > 0 && (p.revents & ev);
}

static int tcp_read_exact(int fd, uint8_t *buf, size_t n, uint64_t deadline) {
    size_t got = 0;
    while (got < n) {
        uint64_t now = zh_now_ms();
        if (now >= deadline) return -1;
        if (!wait_fd(fd, POLLIN, (int)(deadline - now))) return -1;
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) { if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue; return -1; }
        got += (size_t)r;
    }
    return 0;
}

static int tcp_exchange(uint32_t ip_net, uint16_t port, const uint8_t *msg, size_t mlen,
                        uint8_t *out, size_t cap) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_nonblock(fd);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip_net };
    uint64_t deadline = zh_now_ms() + TCP_UP_TIMEOUT;
    int rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc != 0) {
        if (!wait_fd(fd, POLLOUT, TCP_UP_TIMEOUT)) { close(fd); return -1; }
        int err = 0; socklen_t el = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err) { close(fd); return -1; }
    }
    uint8_t frame[2 + QUERY_MAX * 8];
    if (mlen + 2 > sizeof(frame)) { close(fd); return -1; }
    wr16(frame, (uint16_t)mlen);
    memcpy(frame + 2, msg, mlen);
    if (send(fd, frame, mlen + 2, MSG_NOSIGNAL) != (ssize_t)(mlen + 2)) { close(fd); return -1; }
    uint8_t lenb[2];
    if (tcp_read_exact(fd, lenb, 2, deadline) != 0) { close(fd); return -1; }
    size_t rl = rd16(lenb);
    if (rl < 12 || rl > cap || tcp_read_exact(fd, out, rl, deadline) != 0) { close(fd); return -1; }
    close(fd);
    return (int)rl;
}

/* ========================================================================== */
/* Special-name helpers                                                       */
/* ========================================================================== */

static int ends_with(const char *s, size_t sl, const char *suffix) {
    size_t n = strlen(suffix);
    return sl >= n && memcmp(s + sl - n, suffix, n) == 0;
}

/* RFC 6303 style private reverse zones (bogus-priv): never leak to the internet. */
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

static int ptr_name_to_ip(const char *name, uint32_t *ip_net) {
    unsigned a, b, c, d;
    char tail[32];
    if (sscanf(name, "%u.%u.%u.%u.%31s", &a, &b, &c, &d, tail) != 5) return 0;
    if (strcmp(tail, "in-addr.arpa") != 0 || a > 255 || b > 255 || c > 255 || d > 255) return 0;
    uint8_t o[4] = { (uint8_t)d, (uint8_t)c, (uint8_t)b, (uint8_t)a };
    memcpy(ip_net, o, 4);
    return 1;
}

/* ========================================================================== */
/* The decision pipeline                                                      */
/* ========================================================================== */

static size_t handle_query(const uint8_t *q, size_t qlen, const struct sockaddr_in *cli, int via_tcp,
                           uint8_t *out, size_t cap) {
    uint32_t host_ip = ntohl(cli->sin_addr.s_addr);
    if (!acl_ok(host_ip)) { ZS.refused++; return 0; }                    /* silent: not our network */
    if (!rate_ok(cli->sin_addr.s_addr)) {
        ZS.rate_limited++;
        if (qlen >= 12 && cap >= 12) {                                   /* tiny REFUSED, no log flood */
            memset(out, 0, 12);
            memcpy(out, q, 2);
            wr16(out + 2, (uint16_t)(0x8000 | (rd16(q + 2) & 0x0100) | 0x0080 | 5));
            return 12;
        }
        return 0;
    }

    qctx_t c;
    memset(&c, 0, sizeof(c));
    c.client = cli->sin_addr.s_addr;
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

    #define FIN(n_, status_) do { zh_stats_record(c.client, c.qtype, (status_), c.name, elapsed_ms(&c), -1); return (n_); } while (0)

    if (c.qclass != 1) FIN(build_rcode_reply(q, &c, out, cap, 5, 0), ZH_ST_REFUSED);

    /* --- local data ------------------------------------------------------ */
    uint32_t lip;
    if (zh_local_lookup(c.name, &lip)) {
        if (c.qtype == 1 || c.qtype == 255) {
            size_t off = reply_header(out, cap, q, &c, 0, 1, 1);
            if (off) off = finish_opt(out, put_rr(out, off, 1, 60, (uint8_t *)&lip, 4), &c);
            FIN(off, ZH_ST_LOCAL);
        }
        FIN(build_rcode_reply(q, &c, out, cap, 0, 1), ZH_ST_LOCAL);       /* name exists, no such type */
    }
    if (c.qtype == 12) {
        uint32_t pip;
        char host[ZH_NAME_MAX];
        if (ptr_name_to_ip(c.name, &pip) && zh_local_ptr(pip, host, sizeof(host))) {
            uint8_t rd[ZH_NAME_MAX + 2];
            int rl = encode_name(host, rd, sizeof(rd));
            size_t off = rl > 0 ? reply_header(out, cap, q, &c, 0, 1, 1) : 0;
            if (off) off = finish_opt(out, put_rr(out, off, 12, 60, rd, (size_t)rl), &c);
            FIN(off, ZH_ST_LOCAL);
        }
    }

    uint32_t fwd_ip = 0; uint16_t fwd_port = 0;
    int has_rule = zh_forward_rule(c.name, &fwd_ip, &fwd_port);

    if (!has_rule) {
        if (strcmp(c.name, "use-application-dns.net") == 0 && zh_blocking_active())
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);   /* Firefox DoH canary */
        if (c.nlen > 0 && !strchr(c.name, '.'))
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);   /* never forward plain names */
        if (is_private_reverse(c.name, c.nlen))
            FIN(build_rcode_reply(q, &c, out, cap, 3, 0), ZH_ST_SPECIAL);   /* bogus-priv */
    }

    /* --- blocking ------------------------------------------------------- */
    if (zh_blocking_active() && c.nlen > 0) {
        uint32_t f = zh_classify(c.name, c.nlen);
        if (!(f & ZH_F_ALLOW)) {
            if (f & ZH_F_DENY) FIN(build_block_reply(q, &c, out, cap), ZH_ST_DENYLIST);
            if (f & ZH_F_GRAV) FIN(build_block_reply(q, &c, out, cap), ZH_ST_GRAVITY);
        }
    }

    /* --- cache ---------------------------------------------------------- */
    size_t clen = 0;
    if (cache_get(&c, out, cap, &clen)) {
        wr16(out, c.id);
        if (!via_tcp && clen > c.udp_size) clen = build_truncated(q, &c, out, cap);
        FIN(clen, ZH_ST_CACHED);
    }

    /* --- forward -------------------------------------------------------- */
    if (via_tcp) {
        uint8_t tmp[RESP_MAX];
        unsigned tried = 0;
        for (int attempt = 0; attempt < 2; attempt++) {
            uint32_t dip; uint16_t dport; int ui = -1;
            if (has_rule) { dip = fwd_ip; dport = fwd_port; if (attempt) break; }
            else {
                ui = pick_upstream(tried);
                if (ui < 0) break;
                tried |= 1u << ui;
                dip = ZH.up_ip[ui]; dport = ZH.up_port[ui];
                ZH.up_sent[ui]++;
            }
            uint64_t t0 = zh_now_ms();
            int n = tcp_exchange(dip, dport, q, qlen, tmp, sizeof(tmp));
            if (n > 0) {
                if (ui >= 0) { ZH.up_ema[ui] = zchg_ema_update(ZH.up_ema[ui], (double)(zh_now_ms() - t0)); ZH.up_ok[ui]++; }
                memcpy(out, tmp, (size_t)n < cap ? (size_t)n : cap);
                return complete_response(&c, q, out, (size_t)n < cap ? (size_t)n : cap, cap, 1, ui);
            }
            penalize(ui);
        }
        size_t n = build_rcode_reply(q, &c, out, cap, 2, 0);
        FIN(n, ZH_ST_FAILED);
    }

    if (qlen > QUERY_MAX) return 0;
    pend_t *p = pend_alloc();
    if (!p || ZH.up_count == 0) FIN(build_rcode_reply(q, &c, out, cap, 2, 0), ZH_ST_FAILED);
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->client = *cli;
    p->c = c;
    p->qlen = (uint16_t)qlen;
    memcpy(p->query, q, qlen);
    p->dest.sin_family = AF_INET;
    if (has_rule) {
        p->fixed_dest = 1;
        p->up_idx = 255;
        p->dest.sin_addr.s_addr = fwd_ip;
        p->dest.sin_port = htons(fwd_port);
    } else {
        int ui = pick_upstream(0);
        p->up_idx = (uint8_t)ui;
        p->tried = (uint8_t)(1u << ui);
        p->dest.sin_addr.s_addr = ZH.up_ip[ui];
        p->dest.sin_port = htons(ZH.up_port[ui]);
    }
    if (pend_new_id(p) != 0) { p->used = 0; FIN(build_rcode_reply(q, &c, out, cap, 2, 0), ZH_ST_FAILED); }
    send_upstream(p);
    return 0;                                                            /* answered later */
    #undef FIN
}

/* ========================================================================== */
/* Event loop hooks                                                           */
/* ========================================================================== */

static void on_upstream_readable(int sock_idx) {
    uint8_t buf[RESP_MAX];
    for (int burst = 0; burst < 64; burst++) {
        struct sockaddr_in src;
        socklen_t sl = sizeof(src);
        ssize_t n = recvfrom(g_up[sock_idx], buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&src, &sl);
        if (n < 0) return;
        if (n < 12) continue;
        uint16_t id = rd16(buf);
        int16_t slot = g_pidx[id];
        if (slot < 0) continue;
        pend_t *p = &g_pend[slot];
        if (!p->used || p->sock_idx != sock_idx) continue;
        if (src.sin_addr.s_addr != p->dest.sin_addr.s_addr || src.sin_port != p->dest.sin_port) continue;
        if (!(rd16(buf + 2) & 0x8000)) continue;                         /* must be a response */
        size_t qwire = p->c.qend - 12;
        if (rd16(buf + 4) != 1 || (size_t)n < 12 + qwire) continue;
        int same = 1;
        for (size_t i = 0; i < qwire && same; i++)
            if (tolower(buf[12 + i]) != tolower(p->query[12 + i])) same = 0;
        if (!same) continue;                                             /* spoofed / mismatched question */

        uint64_t rtt = zh_now_ms() - p->t_sent;
        if (p->up_idx < ZH_MAX_UP) {
            ZH.up_ema[p->up_idx] = zchg_ema_update(ZH.up_ema[p->up_idx], (double)rtt);
            ZH.up_ok[p->up_idx]++;
        }
        size_t fl = complete_response(&p->c, p->query, buf, (size_t)n, sizeof(buf), 0, p->up_idx < ZH_MAX_UP ? p->up_idx : -1);
        if (fl) (void)sendto(g_udp, buf, fl, 0, (struct sockaddr *)&p->client, sizeof(p->client));
        pend_free(p);
    }
}

static void tcp_close(tcpc_t *t) {
    if (t->fd >= 0) close(t->fd);
    t->fd = -1;
    t->len = 0;
}

static void on_tcp_client(tcpc_t *t) {
    ssize_t r = recv(t->fd, t->buf + t->len, sizeof(t->buf) - t->len, MSG_DONTWAIT);
    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) { tcp_close(t); return; }
    if (r < 0) return;
    t->len += (size_t)r;
    t->last = zh_now_ms();
    while (t->len >= 2) {
        size_t ml = rd16(t->buf);
        if (ml < 12 || ml > RESP_MAX) { tcp_close(t); return; }
        if (t->len < 2 + ml) break;
        uint8_t resp[2 + RESP_MAX];
        size_t n = handle_query(t->buf + 2, ml, &t->peer, 1, resp + 2, RESP_MAX);
        if (n > 0) {
            wr16(resp, (uint16_t)n);
            if (send(t->fd, resp, n + 2, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)(n + 2)) { tcp_close(t); return; }
        }
        memmove(t->buf, t->buf + 2 + ml, t->len - 2 - ml);
        t->len -= 2 + ml;
    }
}

void zh_dns_fill_fds(fd_set *rd, int *maxfd) {
    #define ADD(fd_) do { if ((fd_) >= 0 && (fd_) < FD_SETSIZE) { FD_SET((fd_), rd); if ((fd_) > *maxfd) *maxfd = (fd_); } } while (0)
    ADD(g_udp);
    ADD(g_tcp);
    for (int i = 0; i < UP_SOCKS; i++) ADD(g_up[i]);
    for (int i = 0; i < TCP_MAX; i++) ADD(g_tcpc[i].fd);
    #undef ADD
}

void zh_dns_service(fd_set *rd) {
    if (g_udp >= 0 && FD_ISSET(g_udp, rd)) {
        uint8_t in[RESP_MAX], out[RESP_MAX];
        for (int burst = 0; burst < 128; burst++) {
            struct sockaddr_in cli;
            socklen_t sl = sizeof(cli);
            ssize_t n = recvfrom(g_udp, in, sizeof(in), MSG_DONTWAIT, (struct sockaddr *)&cli, &sl);
            if (n < 0) break;
            size_t rl = handle_query(in, (size_t)n, &cli, 0, out, sizeof(out));
            if (rl > 0) (void)sendto(g_udp, out, rl, 0, (struct sockaddr *)&cli, sizeof(cli));
        }
    }
    for (int i = 0; i < UP_SOCKS; i++)
        if (g_up[i] >= 0 && FD_ISSET(g_up[i], rd)) on_upstream_readable(i);

    if (g_tcp >= 0 && FD_ISSET(g_tcp, rd)) {
        for (int burst = 0; burst < 16; burst++) {
            struct sockaddr_in cli;
            socklen_t sl = sizeof(cli);
            int fd = accept4(g_tcp, (struct sockaddr *)&cli, &sl, SOCK_NONBLOCK);
            if (fd < 0) break;
            tcpc_t *slot = NULL;
            for (int i = 0; i < TCP_MAX; i++) if (g_tcpc[i].fd < 0) { slot = &g_tcpc[i]; break; }
            if (!slot || fd >= FD_SETSIZE || !acl_ok(ntohl(cli.sin_addr.s_addr))) { close(fd); continue; }
            slot->fd = fd;
            slot->len = 0;
            slot->peer = cli;
            slot->last = zh_now_ms();
        }
    }
    for (int i = 0; i < TCP_MAX; i++)
        if (g_tcpc[i].fd >= 0 && FD_ISSET(g_tcpc[i].fd, rd)) on_tcp_client(&g_tcpc[i]);
}

void zh_dns_tick(uint64_t now) {
    for (size_t i = 0; i < PEND_MAX; i++) {
        pend_t *p = &g_pend[i];
        if (!p->used || now - p->t_sent < UP_TIMEOUT_MS) continue;
        penalize(p->up_idx < ZH_MAX_UP ? p->up_idx : -1);
        int next = (!p->fixed_dest && p->retries < 1) ? pick_upstream(p->tried) : -1;
        if (next >= 0) {
            p->retries++;
            p->up_idx = (uint8_t)next;
            p->tried |= (uint8_t)(1u << next);
            p->dest.sin_addr.s_addr = ZH.up_ip[next];
            p->dest.sin_port = htons(ZH.up_port[next]);
            send_upstream(p);
            continue;
        }
        uint8_t out[512];
        size_t n = build_rcode_reply(p->query, &p->c, out, sizeof(out), 2, 0);
        zh_stats_record(p->c.client, p->c.qtype, ZH_ST_FAILED, p->c.name, elapsed_ms(&p->c), -1);
        if (n) (void)sendto(g_udp, out, n, 0, (struct sockaddr *)&p->client, sizeof(p->client));
        pend_free(p);
    }
    for (int i = 0; i < TCP_MAX; i++)
        if (g_tcpc[i].fd >= 0 && now - g_tcpc[i].last > TCP_IDLE_MS) tcp_close(&g_tcpc[i]);

    static uint64_t last_sweep;
    if (now - last_sweep >= 1000) { last_sweep = now; cache_sweep(); }
}

int zh_dns_init(void) {
    for (int i = 0; i < UP_SOCKS; i++) g_up[i] = -1;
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

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(ZH.dns_port), .sin_addr.s_addr = ZH.bind_ip };
    int one = 1;

    g_udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_udp < 0) { perror("[ZH] udp socket"); return -1; }
    setsockopt(g_udp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int rb = 1 << 20;
    setsockopt(g_udp, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
    if (bind(g_udp, (struct sockaddr *)&a, sizeof(a)) != 0) {
        fprintf(stderr, "[ZH] cannot bind UDP %u: %s%s\n", ZH.dns_port, strerror(errno),
                ZH.dns_port < 1024 ? " (ports below 1024 need root or CAP_NET_BIND_SERVICE; set ZH_DNS_PORT)" : "");
        return -1;
    }
    set_nonblock(g_udp);

    g_tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (g_tcp < 0) { perror("[ZH] tcp socket"); return -1; }
    setsockopt(g_tcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(g_tcp, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(g_tcp, 64) != 0) {
        fprintf(stderr, "[ZH] cannot bind/listen TCP %u: %s\n", ZH.dns_port, strerror(errno));
        return -1;
    }
    set_nonblock(g_tcp);

    for (int i = 0; i < UP_SOCKS; i++) {
        g_up[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (g_up[i] < 0) return -1;
        struct sockaddr_in any = { .sin_family = AF_INET };            /* OS picks a random ephemeral port */
        if (bind(g_up[i], (struct sockaddr *)&any, sizeof(any)) != 0) return -1;
        set_nonblock(g_up[i]);
    }
    return 0;
}
