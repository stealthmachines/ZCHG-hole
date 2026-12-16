/*
 * test_iter.c - exercises zh_iterative_resolve_seeded() against a small,
 * local, fake referral chain (two forked UDP "servers" on loopback
 * aliases, never touching the real internet) instead of just reviewing
 * zh_iter.c by eye. zh_iter.c's own header comment used to say this file
 * didn't exist yet - "treat it as wired-in-but-unverified until that test
 * exists". It exists now, specifically because a live deployment hit two
 * gaps this test is built to catch: a referral with no glue record for its
 * nameserver (very common - plenty of real domains are hosted with NS at
 * an unrelated registrar/CDN domain) used to hard-fail instead of
 * resolving that nameserver's address separately, and a CNAME-fronted
 * answer (any CDN-fronted site) used to come back as an empty answer
 * section instead of being followed to its target.
 *
 * Fake root:  127.0.0.21:53 - answers everything with a referral (glued
 *             or not, depending on qname) into "example.test".
 * Fake auth:  127.0.0.22:53 - the delegated nameserver for example.test -
 *             answers a handful of names directly, with a CNAME, or with
 *             NXDOMAIN.
 * Blackhole:  127.0.0.23:53 - bound, but never replies to anything, standing
 *             in for an unreachable/filtered real server - this is what a
 *             field report (DNS_PROBE_POSSIBLE / ERR_TIMED_OUT for most
 *             sites, fast only for already-cached ones) turned out to come
 *             down to: root-hints mode can need several real sequential
 *             round trips for an out-of-bailiwick delegation, and the old
 *             fixed 2000ms-per-attempt timeout meant one unresponsive
 *             candidate anywhere in that chain could burn past what a real
 *             stub resolver or browser will wait for a single query.
 *
 * Build/run: `make test_iter` (wired into `make test-hole`).
 */
#define _DEFAULT_SOURCE
#include "../include/zh_iter.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT_IP "127.0.0.21"
#define AUTH_IP "127.0.0.22"
#define BLACKHOLE_IP "127.0.0.23"

static int fails = 0;
static void check(const char *name, int cond, const char *extra) {
    printf("%s %s%s%s\n", cond ? "PASS" : "FAIL", name, extra && !cond ? "  " : "", extra && !cond ? extra : "");
    if (!cond) fails++;
}

/* ---- tiny message-building helpers, test-only (production zh_iter.c has
 * its own, separate ones - this file doesn't touch or reuse that code, by
 * design, so a bug in one can't hide a bug in the other). ---- */
typedef struct { uint8_t buf[2048]; size_t len; } msgbuf_t;

static void mb_u8(msgbuf_t *m, uint8_t v)  { m->buf[m->len++] = v; }
static void mb_u16(msgbuf_t *m, uint16_t v) { mb_u8(m, (uint8_t)(v >> 8)); mb_u8(m, (uint8_t)v); }
static void mb_u32(msgbuf_t *m, uint32_t v) {
    mb_u8(m, (uint8_t)(v >> 24)); mb_u8(m, (uint8_t)(v >> 16)); mb_u8(m, (uint8_t)(v >> 8)); mb_u8(m, (uint8_t)v);
}
static void mb_bytes(msgbuf_t *m, const void *b, size_t n) { memcpy(m->buf + m->len, b, n); m->len += n; }
static void mb_name(msgbuf_t *m, const char *name) {
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        mb_u8(m, (uint8_t)llen);
        mb_bytes(m, p, llen);
        p += llen; if (*p == '.') p++;
    }
    mb_u8(m, 0);
}

static void reply_start(msgbuf_t *m, const uint8_t *req, uint16_t flags, uint16_t an, uint16_t ns, uint16_t ar,
                        size_t qend) {
    m->len = 0;
    mb_bytes(m, req, 2);                 /* echo transaction ID */
    mb_u16(m, flags);
    mb_u16(m, 1);                        /* QDCOUNT=1 */
    mb_u16(m, an); mb_u16(m, ns); mb_u16(m, ar);
    mb_bytes(m, req + 12, qend - 12);     /* echo the question section verbatim (same bytes/case asked) */
}

static void build_a(msgbuf_t *m, const uint8_t *req, size_t qend, const char *name, uint32_t ip) {
    reply_start(m, req, 0x8000, 1, 0, 0, qend);
    mb_name(m, name);
    mb_u16(m, 1 /*A*/); mb_u16(m, 1 /*IN*/); mb_u32(m, 300);
    mb_u16(m, 4);
    mb_u8(m, (uint8_t)(ip >> 24)); mb_u8(m, (uint8_t)(ip >> 16)); mb_u8(m, (uint8_t)(ip >> 8)); mb_u8(m, (uint8_t)ip);
}

static void build_nxdomain(msgbuf_t *m, const uint8_t *req, size_t qend) {
    reply_start(m, req, 0x8000 | 3, 0, 0, 0, qend);
}

static void build_cname(msgbuf_t *m, const uint8_t *req, size_t qend, const char *owner, const char *target) {
    reply_start(m, req, 0x8000, 1, 0, 0, qend);
    mb_name(m, owner);
    mb_u16(m, 5 /*CNAME*/); mb_u16(m, 1); mb_u32(m, 300);
    size_t rdlen_pos = m->len; mb_u16(m, 0);
    size_t rdata_start = m->len;
    mb_name(m, target);
    size_t rdlen = m->len - rdata_start;
    m->buf[rdlen_pos] = (uint8_t)(rdlen >> 8); m->buf[rdlen_pos + 1] = (uint8_t)rdlen;
}

static void build_referral(msgbuf_t *m, const uint8_t *req, size_t qend, const char *child_zone,
                           const char *ns_name, int with_glue, uint32_t glue_ip) {
    reply_start(m, req, 0x8000, 0, 1, with_glue ? 1 : 0, qend);
    mb_name(m, child_zone);
    mb_u16(m, 2 /*NS*/); mb_u16(m, 1); mb_u32(m, 300);
    size_t rdlen_pos = m->len; mb_u16(m, 0);
    size_t rdata_start = m->len;
    mb_name(m, ns_name);
    size_t rdlen = m->len - rdata_start;
    m->buf[rdlen_pos] = (uint8_t)(rdlen >> 8); m->buf[rdlen_pos + 1] = (uint8_t)rdlen;
    if (with_glue) {
        mb_name(m, ns_name);
        mb_u16(m, 1 /*A*/); mb_u16(m, 1); mb_u32(m, 300);
        mb_u16(m, 4);
        mb_u8(m, (uint8_t)(glue_ip >> 24)); mb_u8(m, (uint8_t)(glue_ip >> 16));
        mb_u8(m, (uint8_t)(glue_ip >> 8)); mb_u8(m, (uint8_t)glue_ip);
    }
}

/* Minimal question-name decoder for an incoming query - good enough here
 * since every query this harness ever sees was built by zh_iter.c's own
 * build_query(), which never compresses the question. */
static size_t decode_qname(const uint8_t *req, size_t reqlen, char *out, size_t outcap) {
    size_t off = 12, opos = 0;
    while (off < reqlen && req[off]) {
        uint8_t l = req[off];
        if (opos && opos + 1 < outcap) out[opos++] = '.';
        for (uint8_t i = 0; i < l && off + 1 + i < reqlen; i++)
            if (opos + 1 < outcap) out[opos++] = (char)tolower(req[off + 1 + i]);
        off += (size_t)1 + l;
    }
    out[opos] = '\0';
    return off + 1;   /* position of the null terminator + 1 = start of QTYPE */
}

static uint32_t ipnum(const char *dotted) {
    struct in_addr a; inet_pton(AF_INET, dotted, &a);
    return ntohl(a.s_addr);
}

/* A referral whose glue is an AAAA record (the NS's IPv6 address). */
static void build_referral6(msgbuf_t *m, const uint8_t *req, size_t qend, const char *child_zone,
                            const char *ns_name, const char *glue6) {
    reply_start(m, req, 0x8000, 0, 1, 1, qend);
    mb_name(m, child_zone);
    mb_u16(m, 2 /*NS*/); mb_u16(m, 1); mb_u32(m, 300);
    size_t rdlen_pos = m->len; mb_u16(m, 0);
    size_t rdata_start = m->len;
    mb_name(m, ns_name);
    size_t rdlen = m->len - rdata_start;
    m->buf[rdlen_pos] = (uint8_t)(rdlen >> 8); m->buf[rdlen_pos + 1] = (uint8_t)rdlen;
    mb_name(m, ns_name);
    mb_u16(m, 28 /*AAAA*/); mb_u16(m, 1); mb_u32(m, 300);
    mb_u16(m, 16);
    struct in6_addr a; inet_pton(AF_INET6, glue6, &a);
    mb_bytes(m, &a, 16);
}

enum { ROLE_ROOT, ROLE_AUTH, ROLE_BLACKHOLE, ROLE_ROOT6 };

/* An IPv6 root on ::1 : refers "v6glue.example.test" to ns1 with AAAA glue ::ffff:127.0.0.22, which is the IPv4 fake auth reached through an IPv6 socket. */
static void fake_root6_loop(void) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in6 sa; memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6; sa.sin6_port = htons(53); sa.sin6_addr = in6addr_loopback;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { _exit(1); }
    for (;;) {
        uint8_t req[600]; struct sockaddr_in6 from; socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
        if (n < 12) continue;
        char qname[256];
        size_t qend = decode_qname(req, (size_t)n, qname, sizeof(qname));
        if (qend + 2 > (size_t)n) continue;
        qend += 4;
        msgbuf_t m;
        build_referral6(&m, req, qend, "example.test", "ns1.example.test", "::ffff:127.0.0.22");
        sendto(fd, m.buf, m.len, 0, (struct sockaddr *)&from, fl);
    }
}

static void fake_server_loop(int role) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(53);
    sa.sin_addr.s_addr = inet_addr(role == ROLE_ROOT ? ROOT_IP : role == ROLE_AUTH ? AUTH_IP : BLACKHOLE_IP);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("bind"); _exit(1); }

    if (role == ROLE_BLACKHOLE) {
        uint8_t req[600];
        for (;;) (void)recvfrom(fd, req, sizeof(req), 0, NULL, NULL);   /* receive and silently drop, forever */
    }

    for (;;) {
        uint8_t req[600]; struct sockaddr_in from; socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
        if (n < 12) continue;
        char qname[256];
        size_t qend = decode_qname(req, (size_t)n, qname, sizeof(qname));
        if (qend + 2 > (size_t)n) continue;
        uint16_t qtype = (uint16_t)((req[qend] << 8) | req[qend + 1]);
        qend += 4;   /* past QTYPE+QCLASS */

        msgbuf_t m;
        if (role == ROLE_ROOT) {
            if (qtype == 1 && strcmp(qname, "ns1.example.test") == 0) {
                build_a(&m, req, qend, qname, ipnum(AUTH_IP));
            } else if (qtype == 1 && strcmp(qname, "withglue.example.test") == 0) {
                build_referral(&m, req, qend, "example.test", "ns1.example.test", 1, ipnum(AUTH_IP));
            } else if (qtype == 1 && strcmp(qname, "deepns.example.test") == 0) {
                build_referral(&m, req, qend, "example.test", "nsdeep1.example.test", 0, 0);
            } else if (qtype == 1 && strcmp(qname, "nsdeep1.example.test") == 0) {
                build_referral(&m, req, qend, "example.test", "nsdeep2.example.test", 0, 0);
            } else if (qtype == 1 && strcmp(qname, "nsdeep2.example.test") == 0) {
                build_referral(&m, req, qend, "example.test", "nsdeep3.example.test", 0, 0);
            } else if (qtype == 1 && strcmp(qname, "nsdeep3.example.test") == 0) {
                /* still glueless one level past where the depth bound should
                 * already have stopped the caller from even asking this */
                build_referral(&m, req, qend, "example.test", "nsdeep4.example.test", 0, 0);
            } else {
                /* everything else (www/alias/target/danglingcname/...): a
                 * plain glueless referral to ns1 - the primary case this
                 * test exists for. */
                build_referral(&m, req, qend, "example.test", "ns1.example.test", 0, 0);
            }
        } else {
            if (qtype == 1 && strcmp(qname, "www.example.test") == 0) build_a(&m, req, qend, qname, ipnum("1.2.3.4"));
            else if (qtype == 1 && strcmp(qname, "withglue.example.test") == 0) build_a(&m, req, qend, qname, ipnum("9.9.9.9"));
            else if (qtype == 1 && strcmp(qname, "v6glue.example.test") == 0) build_a(&m, req, qend, qname, ipnum("5.6.7.8"));
            else if (qtype == 1 && strcmp(qname, "alias.example.test") == 0) build_cname(&m, req, qend, qname, "target.example.test");
            else if (qtype == 1 && strcmp(qname, "target.example.test") == 0) build_a(&m, req, qend, qname, ipnum("5.6.7.8"));
            else if (qtype == 1 && strcmp(qname, "danglingcname.example.test") == 0) build_cname(&m, req, qend, qname, "doesnotexist.example.test");
            else build_nxdomain(&m, req, qend);
        }
        sendto(fd, m.buf, m.len, 0, (struct sockaddr *)&from, fl);
    }
}

static size_t build_client_query(const char *qname, uint16_t qtype, uint8_t *out) {
    size_t pos = 0;
    out[pos++] = 0xAB; out[pos++] = 0xCD;         /* arbitrary client transaction ID */
    out[pos++] = 0x01; out[pos++] = 0x00;         /* flags: RD=1 */
    out[pos++] = 0x00; out[pos++] = 0x01;         /* QDCOUNT=1 */
    out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        out[pos++] = (uint8_t)llen; memcpy(out + pos, p, llen); pos += llen;
        p += llen; if (*p == '.') p++;
    }
    out[pos++] = 0;
    out[pos++] = (uint8_t)(qtype >> 8); out[pos++] = (uint8_t)qtype;
    out[pos++] = 0x00; out[pos++] = 0x01;
    return pos;
}

/* Bytewise search for an A/CNAME rdata block, so this test doesn't need
 * its own full RR parser for the (possibly name-compressed) output. */
static int contains(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) if (memcmp(hay + i, needle, nlen) == 0) return 1;
    return 0;
}
static int has_a_record(const uint8_t *out, size_t outlen, const char *ip) {
    uint8_t want[10] = { 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04 };  /* TYPE=A CLASS=IN TTL=300 RDLEN=4 */
    uint8_t full[14]; memcpy(full, want, 10);
    struct in_addr a; inet_pton(AF_INET, ip, &a);
    memcpy(full + 10, &a.s_addr, 4);
    return contains(out, outlen, full, 14);
}
static int has_name_bytes(const uint8_t *out, size_t outlen, const char *name) {
    msgbuf_t m; m.len = 0; mb_name(&m, name);
    return contains(out, outlen, m.buf, m.len);
}

static const char **one(const char *ip) { static const char *a[1]; a[0] = ip; return a; }

int main(void) {
    setenv("ZH_ITER_FAMILIES", "46", 1);     /* the fake servers are on loopback: use both families without probing for a route */
    pid_t root_pid = fork();
    if (root_pid == 0) { fake_server_loop(ROLE_ROOT); _exit(0); }
    pid_t auth_pid = fork();
    if (auth_pid == 0) { fake_server_loop(ROLE_AUTH); _exit(0); }
    pid_t bh_pid = fork();
    if (bh_pid == 0) { fake_server_loop(ROLE_BLACKHOLE); _exit(0); }
    pid_t r6_pid = fork();
    if (r6_pid == 0) { fake_root6_loop(); _exit(0); }
    usleep(150000);   /* let all children bind before the first query */

    const char **roots = one(ROOT_IP);
    uint8_t q[320], out[2048]; size_t qlen; int rc;

    /* 1. Baseline regression: a referral WITH glue still resolves exactly
     *    as it did before this fix touched the glueless case. */
    qlen = build_client_query("withglue.example.test", 1, q);
    rc = zh_iterative_resolve_seeded(roots, 1, q, qlen, out, sizeof(out));
    check("glued referral still resolves", rc > 0 && (out[3] & 0xF) == 0 && has_a_record(out, (size_t)rc, "9.9.9.9"), "");

    /* 2. The actual bug: a referral with NO glue for its NS used to
     *    hard-fail outright. It should now resolve the NS's own address
     *    from scratch and continue. */
    qlen = build_client_query("www.example.test", 1, q);
    rc = zh_iterative_resolve_seeded(roots, 1, q, qlen, out, sizeof(out));
    check("glueless referral resolves via NS address lookup", rc > 0 && (out[3] & 0xF) == 0 && has_a_record(out, (size_t)rc, "1.2.3.4"), "");

    /* 3. CNAME chase: the terminal answer is a CNAME, not an A record -
     *    it must be followed to its target rather than returned empty. */
    qlen = build_client_query("alias.example.test", 1, q);
    rc = zh_iterative_resolve_seeded(roots, 1, q, qlen, out, sizeof(out));
    uint16_t ancount = rc > 0 ? (uint16_t)((out[6] << 8) | out[7]) : 0;
    check("CNAME chase resolves to the target's address", rc > 0 && (out[3] & 0xF) == 0 && ancount == 2 &&
          has_name_bytes(out, (size_t)rc, "target.example.test") && has_a_record(out, (size_t)rc, "5.6.7.8"), "");

    /* 4. CNAME chase to a name that doesn't exist: the CNAME itself should
     *    still be reported, with NXDOMAIN as the overall rcode - not a
     *    silently empty success. */
    qlen = build_client_query("danglingcname.example.test", 1, q);
    rc = zh_iterative_resolve_seeded(roots, 1, q, qlen, out, sizeof(out));
    check("CNAME to a nonexistent target yields NXDOMAIN, not a silent empty answer",
         rc > 0 && (out[3] & 0xF) == 3 && has_name_bytes(out, (size_t)rc, "doesnotexist.example.test"), "");

    /* 5. Depth guard: a pathological chain of glueless NS referrals must
     *    fail cleanly (bounded recursion) instead of hanging or crashing. */
    qlen = build_client_query("deepns.example.test", 1, q);
    rc = zh_iterative_resolve_seeded(roots, 1, q, qlen, out, sizeof(out));
    check("a too-deep glueless NS chain fails cleanly instead of recursing forever", rc < 0, "");

    /* 6. The field bug this budget exists for: a resolution whose ONLY
     * candidate server never answers at all (standing in for an
     * unreachable/filtered real server) must fail within comfortably less
     * than one real stub resolver's own patience (Windows' default retry
     * timeout is ~2s per try) - not grind through the old fixed
     * per-attempt timeout repeated across every hop/candidate/nested
     * lookup, which could add up to tens of seconds or more. */
    const char **blackhole = one(BLACKHOLE_IP);
    qlen = build_client_query("www.example.test", 1, q);
    struct timeval t0, t1; gettimeofday(&t0, NULL);
    rc = zh_iterative_resolve_seeded(blackhole, 1, q, qlen, out, sizeof(out));
    gettimeofday(&t1, NULL);
    long elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000;
    printf("(unreachable-server resolution took %ldms)\n", elapsed_ms);
    char tbuf[64]; snprintf(tbuf, sizeof(tbuf), "took %ldms", elapsed_ms);
    check("an unreachable server fails within the overall budget, not stacked per-attempt timeouts",
         rc < 0 && elapsed_ms < 2500, tbuf);

    /* 7. IPv6: the walk starts at a server given by its IPv6 address, follows a referral whose glue is an AAAA record, and gets the answer.
     *    Skipped where the machine has no IPv6 loopback. */
    {
        int s6 = socket(AF_INET6, SOCK_DGRAM, 0), have6 = 0;
        if (s6 >= 0) { struct sockaddr_in6 t; memset(&t, 0, sizeof t); t.sin6_family = AF_INET6; t.sin6_addr = in6addr_loopback; t.sin6_port = htons(5353); have6 = bind(s6, (struct sockaddr *)&t, sizeof t) == 0; close(s6); }
        if (!have6) printf("SKIP  7. IPv6: no IPv6 loopback here\n");
        else {
            const char **r6 = one("::1");
            qlen = build_client_query("v6glue.example.test", 1, q);
            rc = zh_iterative_resolve_seeded(r6, 1, q, qlen, out, sizeof(out));
            check("IPv6: starts at an IPv6 server and follows AAAA glue", rc > 0 && (out[3] & 0xF) == 0 && has_a_record(out, (size_t)rc, "5.6.7.8"), "");
        }
    }

    kill(r6_pid, SIGKILL); waitpid(r6_pid, NULL, 0);
    kill(root_pid, SIGKILL); kill(auth_pid, SIGKILL); kill(bh_pid, SIGKILL);
    waitpid(root_pid, NULL, 0); waitpid(auth_pid, NULL, 0); waitpid(bh_pid, NULL, 0);

    printf(fails ? "" : "ALL PASSED\n");
    return fails ? 1 : 0;
}
