/*
 * zh_util.c - small shared helpers for the ZCHG sinkhole.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"

#include <arpa/inet.h>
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

int zh_parse_cidr(const char *s, uint32_t *net_host, uint32_t *mask_host) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", s);
    char *slash = strchr(buf, '/');
    int bits = 32;
    if (slash) {
        *slash = '\0';
        char *end = NULL;
        long b = strtol(slash + 1, &end, 10);
        if (!end || *end != '\0' || b < 0 || b > 32) return -1;
        bits = (int)b;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) return -1;
    uint32_t mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
    *mask_host = mask;
    *net_host = ntohl(a.s_addr) & mask;
    return 0;
}

int zh_parse_hostport(const char *s, uint32_t *ip_net, uint16_t *port_host, uint16_t defport) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", s);
    uint16_t port = defport;
    char *colon = strrchr(buf, ':');
    if (colon && strchr(buf, ':') == colon) {     /* exactly one colon: ip:port (IPv4) */
        *colon = '\0';
        long p = strtol(colon + 1, NULL, 10);
        if (p <= 0 || p > 65535) return -1;
        port = (uint16_t)p;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) return -1;
    *ip_net = a.s_addr;
    *port_host = port;
    return 0;
}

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
