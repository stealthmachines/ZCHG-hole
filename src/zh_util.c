/*
 * zh_util.c - small shared helpers for the ZCHG sinkhole.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_transport.h"
#include <pthread.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>

#define ZH_SB_MAX (4u * 1024u * 1024u)

uint64_t zh_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

uint64_t zh_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

void zh_rand(void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = getrandom(p, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            FILE *f = fopen("/dev/urandom", "rb");
            if (f) {
                size_t got = fread(p, 1, n, f);
                fclose(f);
                if (got == n) return;
            }
            /* last resort: never leave the buffer predictable-zero */
            for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(rand() >> 3);
            return;
        }
        p += r;
        n -= (size_t)r;
    }
}

uint16_t zh_rand16(void) {
    uint16_t v;
    zh_rand(&v, sizeof(v));
    return v;
}

/* ---- string builder ------------------------------------------------------ */

void zh_sb_init(zh_sb_t *sb) {
    sb->p = NULL; sb->len = 0; sb->cap = 0; sb->oom = 0;
}

void zh_sb_free(zh_sb_t *sb) {
    free(sb->p);
    sb->p = NULL; sb->len = sb->cap = 0;
}

static int zh_sb_reserve(zh_sb_t *sb, size_t extra) {
    if (sb->oom) return -1;
    size_t need = sb->len + extra + 1;
    if (need > ZH_SB_MAX) { sb->oom = 1; return -1; }
    if (need <= sb->cap) return 0;
    size_t ncap = sb->cap ? sb->cap : 1024;
    while (ncap < need) ncap *= 2;
    char *np = (char *)realloc(sb->p, ncap);
    if (!np) { sb->oom = 1; return -1; }
    sb->p = np; sb->cap = ncap;
    return 0;
}

void zh_sb_printf(zh_sb_t *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0 || zh_sb_reserve(sb, (size_t)n) != 0) { va_end(ap2); return; }
    vsnprintf(sb->p + sb->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
}

void zh_sb_json_str(zh_sb_t *sb, const char *s) {
    if (!s) s = "";
    if (zh_sb_reserve(sb, strlen(s) * 6 + 2) != 0) return;
    char *o = sb->p + sb->len;
    *o++ = '"';
    for (const unsigned char *c = (const unsigned char *)s; *c; c++) {
        switch (*c) {
            case '"':  *o++ = '\\'; *o++ = '"';  break;
            case '\\': *o++ = '\\'; *o++ = '\\'; break;
            case '\n': *o++ = '\\'; *o++ = 'n';  break;
            case '\r': *o++ = '\\'; *o++ = 'r';  break;
            case '\t': *o++ = '\\'; *o++ = 't';  break;
            default:
                if (*c < 0x20 || *c == 0x7f || *c == '<' || *c == '>' || *c == '&') {
                    /* control chars and HTML metacharacters become \u escapes */
                    o += sprintf(o, "\\u%04x", *c);
                } else {
                    *o++ = (char)*c;
                }
        }
    }
    *o++ = '"';
    sb->len = (size_t)(o - sb->p);
    sb->p[sb->len] = '\0';
}

/* ---- parsing ------------------------------------------------------------- */

int zh_mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0750) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0750) != 0 && errno != EEXIST) return -1;
    return 0;
}

int zh_ct_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    unsigned char diff = (unsigned char)(la != lb);
    size_t n = la < lb ? la : lb;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* Hostname-ish validation: [a-z0-9._-], dotted, label <= 63, total <= 253, at
 * least one dot, not an IPv4 literal. Input must already be lowercase. */
int zh_valid_domain(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || n > 253) return 0;
    int dots = 0, all_num = 1;
    size_t label = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '.') {
            if (label == 0) return 0;               /* empty label */
            label = 0;
            dots++;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return 0;
        if (!(c >= '0' && c <= '9')) all_num = 0;
        if (++label > 63) return 0;
    }
    if (label == 0) return 0;                        /* trailing dot handled by caller */
    if (dots < 1) return 0;
    if (all_num) return 0;                           /* looks like an IPv4 address */
    return 1;
}

/* Lowercase, strip trailing dot, honour a leading "*." (wildcard). */
int zh_norm_domain(const char *in, char *out, size_t cap, int *wildcard) {
    while (*in == ' ' || *in == '\t') in++;
    size_t n = strlen(in);
    while (n > 0 && (in[n - 1] == ' ' || in[n - 1] == '\t' || in[n - 1] == '\r' ||
                     in[n - 1] == '\n' || in[n - 1] == '.')) n--;
    int wc = 0;
    if (n >= 2 && in[0] == '*' && in[1] == '.') { wc = 1; in += 2; n -= 2; }
    if (n == 0 || n >= cap) return -1;
    for (size_t i = 0; i < n; i++) out[i] = (char)tolower((unsigned char)in[i]);
    out[n] = '\0';
    if (!zh_valid_domain(out)) return -1;
    if (wildcard && wc) *wildcard = 1;
    return 0;
}

/* ---- addresses ------------------------------------------------------------- */

int zh_addr_parse(const char *s, zh_addr_t *a) {
    memset(a, 0, sizeof(*a));
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) == 1) { a->fam = 4; memcpy(a->b, &v4, 4); return 0; }
    if (inet_pton(AF_INET6, s, &v6) == 1) { a->fam = 6; memcpy(a->b, &v6, 16); return 0; }
    return -1;
}

void zh_addr_str(const zh_addr_t *a, char *buf, size_t cap) {
    if (a->fam == 4) inet_ntop(AF_INET, a->b, buf, (socklen_t)cap);
    else if (a->fam == 6) inet_ntop(AF_INET6, a->b, buf, (socklen_t)cap);
    else snprintf(buf, cap, "-");
}

void zh_addr_from_sa(const struct sockaddr *sa, zh_addr_t *a) {
    memset(a, 0, sizeof(*a));
    if (sa->sa_family == AF_INET) {
        a->fam = 4;
        memcpy(a->b, &((const struct sockaddr_in *)sa)->sin_addr, 4);
    } else if (sa->sa_family == AF_INET6) {
        const struct in6_addr *x = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(x)) { a->fam = 4; memcpy(a->b, x->s6_addr + 12, 4); }
        else { a->fam = 6; memcpy(a->b, x, 16); }
    }
}

socklen_t zh_addr_to_sa(const zh_addr_t *a, uint16_t port, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    if (a->fam == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, a->b, 16);
        return sizeof(*s6);
    }
    struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
    s4->sin_family = AF_INET;
    s4->sin_port = htons(port);
    memcpy(&s4->sin_addr, a->b, 4);
    return sizeof(*s4);
}

int zh_addr_eq(const zh_addr_t *a, const zh_addr_t *b) {
    if (a->fam != b->fam) return 0;
    return memcmp(a->b, b->b, a->fam == 4 ? 4 : 16) == 0;
}

int zh_addr_is_loopback(const zh_addr_t *a) {
    if (a->fam == 4) return a->b[0] == 127;
    if (a->fam == 6) {
        static const uint8_t lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        return memcmp(a->b, lo, 16) == 0;
    }
    return 0;
}

void zh_addr_mask(const zh_addr_t *a, int bits, zh_addr_t *out) {
    *out = *a;
    int total = a->fam == 4 ? 32 : 128;
    if (bits >= total) return;
    for (int i = 0; i < (a->fam == 4 ? 4 : 16); i++) {
        int keep = bits - i * 8;
        if (keep >= 8) continue;
        out->b[i] = keep <= 0 ? 0 : (uint8_t)(a->b[i] & (0xFF << (8 - keep)));
    }
}

int zh_cidr_parse(const char *s, zh_cidr_t *c) {
    char buf[96];
    snprintf(buf, sizeof(buf), "%s", s);
    char *slash = strchr(buf, '/');
    int bits = -1;
    if (slash) {
        *slash = '\0';
        char *end = NULL;
        long b = strtol(slash + 1, &end, 10);
        if (!end || *end != '\0' || b < 0) return -1;
        bits = (int)b;
    }
    zh_addr_t a;
    if (zh_addr_parse(buf, &a) != 0) return -1;
    int total = a.fam == 4 ? 32 : 128;
    if (bits < 0) bits = total;
    if (bits > total) return -1;
    zh_addr_mask(&a, bits, &c->net);
    c->bits = (uint8_t)bits;
    return 0;
}

int zh_cidr_match(const zh_cidr_t *c, const zh_addr_t *a) {
    if (c->net.fam != a->fam) return 0;
    zh_addr_t m;
    zh_addr_mask(a, c->bits, &m);
    return zh_addr_eq(&m, &c->net);
}

/* "1.2.3.4", "1.2.3.4:53", "[::1]:53", "::1" */
int zh_hostport_parse(const char *s, zh_addr_t *a, uint16_t *port, uint16_t defport) {
    char buf[96];
    snprintf(buf, sizeof(buf), "%s", s);
    *port = defport;
    char *host = buf;
    if (buf[0] == '[') {
        char *rb = strchr(buf, ']');
        if (!rb) return -1;
        *rb = '\0';
        host = buf + 1;
        if (rb[1] == ':') {
            long p = strtol(rb + 2, NULL, 10);
            if (p <= 0 || p > 65535) return -1;
            *port = (uint16_t)p;
        }
    } else if (strchr(buf, ':') && strchr(buf, ':') == strrchr(buf, ':')) {   /* exactly one colon */
        char *c = strchr(buf, ':');
        *c = '\0';
        long p = strtol(c + 1, NULL, 10);
        if (p <= 0 || p > 65535) return -1;
        *port = (uint16_t)p;
    }
    return zh_addr_parse(host, a);
}

uint32_t zh_addr_hash(const zh_addr_t *a) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < (a->fam == 4 ? 4 : 16); i++) { h ^= a->b[i]; h *= 16777619u; }
    return h ^ (h >> 15);
}

int zh_parse_mac(const char *s, uint8_t mac[6]) {
    unsigned v[6];
    char tail;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x%c", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &tail) != 6 &&
        sscanf(s, "%x-%x-%x-%x-%x-%x%c", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &tail) != 6) return -1;
    for (int i = 0; i < 6; i++) { if (v[i] > 255) return -1; mac[i] = (uint8_t)v[i]; }
    return 0;
}

void zh_mac_str(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Plain lowercase hex, no separators - used for DHCPv6 DUIDs (variable
 * length, 2-20 bytes per RFC 8415) both on the wire (API/persistence/sync)
 * and as the client-identity key, mirroring zh_mac_str()'s role for v4. */
void zh_hex_str(const uint8_t *buf, size_t len, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < len && o + 2 < cap; i++) { snprintf(out + o, cap - o, "%02x", buf[i]); o += 2; }
    out[o] = '\0';
}

int zh_parse_hex(const char *s, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t n = strlen(s);
    if (n == 0 || n % 2 != 0 || n / 2 > out_cap) return -1;
    for (size_t i = 0; i < n; i += 2) {
        unsigned v;
        if (sscanf(s + i, "%02x", &v) != 1) return -1;
        out[i / 2] = (uint8_t)v;
    }
    *out_len = n / 2;
    return 0;
}

/* ---- node addresses as 32-bit keys: IPv4 as itself, IPv6 as a key in the 240/4 block (see zchg_transport.h) ---- */
#define KEY6_MAX 256
static pthread_mutex_t g_key_mu = PTHREAD_MUTEX_INITIALIZER;
static struct { uint32_t key; uint8_t b[16]; } g_key6[KEY6_MAX];
static int g_key6_n;

int zh_key_is6(uint32_t key) { return (ntohl(key) & 0xF0000000u) == 0xF0000000u; }

static uint32_t key6_register(const uint8_t *b) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) { h ^= b[i]; h *= 16777619u; }
    uint32_t key = htonl(0xF0000000u | ((h ^ (h >> 28)) & 0x0FFFFFFFu) | 1u);
    pthread_mutex_lock(&g_key_mu);
    for (int i = 0; i < g_key6_n; i++) if (g_key6[i].key == key) { uint32_t r = memcmp(g_key6[i].b, b, 16) == 0 ? key : 0; pthread_mutex_unlock(&g_key_mu); return r; }
    if (g_key6_n >= KEY6_MAX) { pthread_mutex_unlock(&g_key_mu); return 0; }
    g_key6[g_key6_n].key = key; memcpy(g_key6[g_key6_n].b, b, 16); g_key6_n++;
    pthread_mutex_unlock(&g_key_mu);
    return key;
}

static uint32_t key_from_addr(const zh_addr_t *a) {
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    uint32_t k;
    if (a->fam == 4) { memcpy(&k, a->b, 4); return k; }
    if (a->fam == 6 && memcmp(a->b, mapped, 12) == 0) { memcpy(&k, a->b + 12, 4); return k; }
    return a->fam == 6 ? key6_register(a->b) : 0;
}

uint32_t zh_key_from_text(const char *text) {
    zh_addr_t a;
    return text && zh_addr_parse(text, &a) == 0 ? key_from_addr(&a) : 0;
}

uint32_t zh_key_from_sockaddr(const struct sockaddr *sa) {
    zh_addr_t a; memset(&a, 0, sizeof a);
    if (sa->sa_family == AF_INET) { a.fam = 4; memcpy(a.b, &((const struct sockaddr_in *)sa)->sin_addr, 4); }
    else if (sa->sa_family == AF_INET6) { a.fam = 6; memcpy(a.b, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16); }
    else return 0;
    return key_from_addr(&a);
}

int zh_key_sockaddr(uint32_t key, uint16_t port, struct sockaddr_storage *ss, socklen_t *sl) {
    memset(ss, 0, sizeof *ss);
    if (!zh_key_is6(key)) {
        struct sockaddr_in *a = (struct sockaddr_in *)ss;
        a->sin_family = AF_INET; a->sin_port = htons(port); a->sin_addr.s_addr = key; *sl = sizeof *a; return 0;
    }
    pthread_mutex_lock(&g_key_mu);
    for (int i = 0; i < g_key6_n; i++) if (g_key6[i].key == key) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        a->sin6_family = AF_INET6; a->sin6_port = htons(port); memcpy(&a->sin6_addr, g_key6[i].b, 16); *sl = sizeof *a;
        pthread_mutex_unlock(&g_key_mu); return 0;
    }
    pthread_mutex_unlock(&g_key_mu);
    return -1;
}

void zh_key_text(uint32_t key, char *buf, size_t cap) {
    struct sockaddr_storage ss; socklen_t sl;
    if (zh_key_sockaddr(key, 0, &ss, &sl) != 0) { snprintf(buf, cap, "?"); return; }
    if (ss.ss_family == AF_INET6) inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&ss)->sin6_addr, buf, (socklen_t)cap);
    else inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, buf, (socklen_t)cap);
}
