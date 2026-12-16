/*
 * zh_iter.c - see include/zh_iter.h
 *
 * Phase 1 (root-hints iteration) ported from a Python prototype validated
 * against live root servers and a local fake referral chain; the C port's
 * own hop-following/glue/anti-spoof logic has not yet been re-run against
 * that fake-chain harness in this tree (tests/test_iter.c does not exist
 * here - treat it as wired-in-but-unverified until that test exists).
 *
 * Phase 2 (this revision) adds EDNS0/DO, TCP fallback on truncation (both
 * needed for DNSSEC material to arrive at all - the original UDP-only,
 * no-OPT query was a correctness gap even before DNSSEC, since any
 * sufficiently large plain answer would have silently failed instead of
 * retrying over TCP), and a chain-of-trust walk hooked directly into the
 * existing hop loop: DS is checked at each referral against the parent
 * zone's already-validated keyset, the child's DNSKEY is fetched and
 * checked against that DS before its answers are trusted, and the
 * terminal answer (or NXDOMAIN/NODATA denial) is checked against the
 * last validated zone's keyset. See include/zh_dnssec.h for exactly what
 * is and is not covered (algorithms 8/13, NSEC + NSEC3 common-case denial).
 */
#include "zh_iter.h"
#include "zh_dnssec.h"
#include "zchg_hole.h"
#include <stdlib.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <time.h>
#include <pthread.h>

#define ZH_ITER_MAX_HOPS        20
#define ZH_ITER_SERVERS_PER_HOP 3     /* how many candidate servers to try per hop before failing it */
/* set by the worker pool around each job (zh_worker.c): the time by which
 * the client has already been answered, so resolution must not outlive it */
__thread uint64_t zh_job_deadline_ms;

#define ZH_ITER_TIMEOUT_MS      600   /* per-attempt cap; see ZH_ITER_BUDGET_MS below for why this isn't 2-3s */
#define ZH_ITER_MAX_NEXT        8     /* cap next-hop server list size */
#define ZH_ITER_UDP_MSGBUF      4096  /* generous for DO=1 responses (RRSIG/DNSKEY are large) */
#define ZH_ITER_TCP_MSGBUF      65535
#define ZH_ITER_EDNS_BUFSIZE    1232  /* RFC 9715 recommended default */
#define ZH_ITER_MAX_CNAME_CHAIN      8  /* CNAME hops followed before giving up (loop guard) */
#define ZH_ITER_MAX_NS_RESOLVE_DEPTH 2  /* how deep glue-less NS address resolution may recurse */

/* Overall wall-clock ceiling for one whole top-level resolution (every hop
 * of the main chain, every CNAME link, and every nested glue-less-NS
 * address lookup, combined) - not just a per-query timeout. Found the hard
 * way: a real out-of-bailiwick delegation (e.g. a domain whose NS are
 * "somebody.ns.cloudflare.com" rather than inside its own zone - ordinary,
 * common, and exactly what triggers the glue-less-NS fallback below) can
 * need several real sequential round trips (outer chain hop, then a fresh
 * nested root-to-leaf walk just to find that NS's own address), and if
 * even one candidate server along the way doesn't answer, the old fixed
 * 2000ms-per-attempt timeout meant that single stall alone could burn past
 * what any real stub resolver or browser will wait for one query (Windows'
 * own default retry patience is ~2s per try) - so the client gave up and
 * showed a generic timeout before this resolver's own (correct, bounded,
 * but too slow) answer ever arrived. This budget - plus a much shorter
 * per-attempt timeout, since any genuinely reachable server replies in
 * tens of milliseconds, not seconds - makes sure a resolution that can
 * complete, completes well within a client's own patience, and one that
 * can't fails fast with an honest SERVFAIL instead of silence. */
#define ZH_ITER_BUDGET_MS       1700
#define ZH_ITER_BUDGET_DNSSEC_MS 3500   /* under zh_dns.c's JOB_MAX_MS (6000) */

#define RRTYPE_A       1
#define RRTYPE_NS      2
#define RRTYPE_CNAME   5
#define RRTYPE_AAAA    28
#define RRTYPE_OPT     41
#define RRTYPE_DS      43
#define RRTYPE_RRSIG   46
#define RRTYPE_DNSKEY  48

/* The 13 IANA root server IPv4 addresses - public, static, stable data. */
static const char *ROOT_HINTS[] = {
    "198.41.0.4", "199.9.14.201", "192.33.4.12", "199.7.91.13", "192.203.230.10",
    "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
    "193.0.14.129", "199.7.83.42", "202.12.27.33",
    /* the same 13 servers over IPv6 (IANA root hints). Used only when this node can reach IPv6 (fam_ok). */
    "2001:503:ba3e::2:30", "2001:500:200::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e",
    "2001:500:2f::f", "2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30",
    "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
};
#define ROOT_HINT_COUNT (sizeof(ROOT_HINTS) / sizeof(ROOT_HINTS[0]))

#define ZH_IPLEN 46     /* a text address: IPv4 or IPv6 */

/* Whether this node has a route for a family, found by connecting (not sending) a UDP socket to a root server; checked again every 30 s.
 * A node with no IPv6 never lists IPv6 servers, a node with only IPv6 never lists IPv4 ones, and one with both uses both. */
static int fam_ok(int v6) {
    static int ok[2] = { 1, 0 }; static time_t at[2];
    const char *force = getenv("ZH_ITER_FAMILIES");           /* "4", "6" or "46": use exactly these, no probing */
    if (force && *force) return strchr(force, v6 ? '6' : '4') != NULL;
    time_t now = time(NULL);
    if (at[v6] != 0 && now - at[v6] < 30) return ok[v6];
    at[v6] = now;
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0), r = 0;
    if (fd >= 0) {
        if (v6) { struct sockaddr_in6 a; memset(&a, 0, sizeof a); a.sin6_family = AF_INET6; a.sin6_port = htons(53); inet_pton(AF_INET6, "2001:503:ba3e::2:30", &a.sin6_addr); r = connect(fd, (struct sockaddr *)&a, sizeof a) == 0; }
        else    { struct sockaddr_in a;  memset(&a, 0, sizeof a); a.sin_family = AF_INET;   a.sin_port = htons(53);  inet_pton(AF_INET, "198.41.0.4", &a.sin_addr); r = connect(fd, (struct sockaddr *)&a, sizeof a) == 0; }
        close(fd);
    }
    ok[v6] = r;
    return r;
}

/* Text address to socket address, port 53. 0 when it does not parse or this node has no route for its family. */
static int sa_from(const char *ip, struct sockaddr_storage *ss, socklen_t *sl) {
    memset(ss, 0, sizeof *ss);
    if (strchr(ip, ':')) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        a->sin6_family = AF_INET6; a->sin6_port = htons(53);
        if (inet_pton(AF_INET6, ip, &a->sin6_addr) != 1) return 0;
        *sl = sizeof *a; return 1;
    }
    struct sockaddr_in *a = (struct sockaddr_in *)ss;
    a->sin_family = AF_INET; a->sin_port = htons(53);
    if (inet_pton(AF_INET, ip, &a->sin_addr) != 1) return 0;
    *sl = sizeof *a; return 1;
}

/* A glue or answer record that this node can use: an A when IPv4 works, an AAAA when IPv6 works. Writes its text form. */
static int addr_text(uint16_t type, uint16_t rdlen, const uint8_t *r, char *out, size_t cap) {
    if (type == RRTYPE_A && rdlen == 4 && (fam_ok(0) || !fam_ok(1))) { snprintf(out, cap, "%u.%u.%u.%u", r[0], r[1], r[2], r[3]); return 1; }
    if (type == RRTYPE_AAAA && rdlen == 16 && fam_ok(1)) return inet_ntop(AF_INET6, r, out, (socklen_t)cap) != NULL;
    return 0;
}

static void rand_bytes(void *buf, size_t n) {
    if (getrandom(buf, n, 0) == (ssize_t)n) return;
    /* extremely unlikely fallback - still better than nothing */
    uint8_t *p = buf;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rand();
}

/* ---- name parsing with compression-pointer following, bounded ---- */
static int parse_name(const uint8_t *msg, size_t msg_len, size_t off, char *out, size_t out_cap) {
    size_t opos = 0;
    int jumped = 0;
    size_t start_after = off;
    int hops = 0;
    if (out_cap) out[0] = '\0';
    for (;;) {
        if (++hops > 128 || off >= msg_len) return -1;
        uint8_t l = msg[off];
        if (l == 0) {
            if (!jumped) start_after = off + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= msg_len) return -1;
            size_t ptr = (size_t)((l & 0x3F) << 8) | msg[off + 1];
            if (!jumped) start_after = off + 2;
            if (ptr >= msg_len) return -1;
            off = ptr;
            jumped = 1;
            continue;
        }
        if (off + 1 + l >= msg_len + 1 || off + 1 + (size_t)l > msg_len) return -1;
        if (opos > 0) { if (opos + 1 >= out_cap) return -1; out[opos++] = '.'; }
        for (uint8_t i = 0; i < l; i++) {
            if (opos + 1 >= out_cap) return -1;
            out[opos++] = (char)msg[off + 1 + i];
        }
        off += 1 + l;
    }
    out[opos] = '\0';
    return (int)start_after;
}

/* ---- build a query: fresh random ID, 0x20-randomized qname, optional
 * EDNS0 OPT with DO set (needed for a server to include any DNSSEC
 * material at all - RFC 4035 section 3.2.1). ---- */
static size_t build_query(const char *qname, uint16_t qtype, int want_dnssec, uint16_t *out_id,
                          char *sent_qname, size_t sent_cap, uint8_t *out, size_t cap) {
    uint16_t id; rand_bytes(&id, 2);
    *out_id = id;
    /* The root is "." in dotted form but has zero labels on the wire (and
     * parse_name() decodes an echoed root question as ""). Without this the
     * label loop below sees an empty label and refuses to build the query,
     * so the root DNSKEY fetch - the very first step of every DNSSEC chain -
     * always failed and every zone silently came out "insecure". */
    if (qname[0] == '.' && qname[1] == '\0') qname = "";

    uint8_t case_mask[256];
    rand_bytes(case_mask, sizeof(case_mask));

    size_t qn_len = strlen(qname);
    if (qn_len >= sent_cap) qn_len = sent_cap - 1;
    for (size_t i = 0; i < qn_len; i++) {
        char c = qname[i];
        sent_qname[i] = (case_mask[i % sizeof(case_mask)] & 1)
                        ? (char)toupper((unsigned char)c) : (char)tolower((unsigned char)c);
    }
    sent_qname[qn_len] = '\0';

    size_t pos = 0;
    if (cap < 12) return 0;
    out[pos++] = (uint8_t)(id >> 8); out[pos++] = (uint8_t)id;
    out[pos++] = 0x00; out[pos++] = 0x00;  /* flags: RD=0, we want referrals not recursion */
    out[pos++] = 0x00; out[pos++] = 0x01;  /* QDCOUNT=1 */
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = want_dnssec ? 0x01 : 0x00;  /* ARCOUNT: 1 OPT RR if requested */

    const char *p = sent_qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || pos + 1 + llen + 5 > cap) return 0;
        out[pos++] = (uint8_t)llen;
        memcpy(out + pos, p, llen); pos += llen;
        p += llen; if (*p == '.') p++;
    }
    if (pos + 5 > cap) return 0;
    out[pos++] = 0x00;
    out[pos++] = (uint8_t)(qtype >> 8); out[pos++] = (uint8_t)qtype;
    out[pos++] = 0x00; out[pos++] = 0x01;  /* QCLASS=IN */

    if (want_dnssec) {
        if (pos + 11 > cap) return 0;
        out[pos++] = 0x00;                                             /* OPT owner: root */
        out[pos++] = (uint8_t)(RRTYPE_OPT >> 8); out[pos++] = (uint8_t)RRTYPE_OPT;
        out[pos++] = (uint8_t)(ZH_ITER_EDNS_BUFSIZE >> 8); out[pos++] = (uint8_t)ZH_ITER_EDNS_BUFSIZE; /* "class" = UDP payload size */
        out[pos++] = 0x00;                                             /* extended rcode */
        out[pos++] = 0x00;                                             /* version */
        out[pos++] = 0x80; out[pos++] = 0x00;                          /* flags: DO=1 */
        out[pos++] = 0x00; out[pos++] = 0x00;                          /* rdlength = 0, no options */
    }
    return pos;
}

typedef struct {
    char    name[256];
    uint16_t type, class;
    uint32_t ttl;
    uint16_t rdlen;
    size_t   rdata_off;   /* offset of rdata within the message buffer */
} rr_t;

#define MAX_RRS 48

typedef struct {
    uint8_t  msg[ZH_ITER_TCP_MSGBUF];
    size_t   msg_len;
    int      rcode;
    int      tc;                  /* truncated - caller should retry over TCP */
    int      aa;                  /* authoritative answer */
    rr_t     answers[MAX_RRS];   int n_answers;
    rr_t     authority[MAX_RRS]; int n_authority;
    rr_t     additional[MAX_RRS]; int n_additional;
} parsed_t;

/* Parse up to max_rrs resource records starting at *off; advances *off.
 * OPT (type 41) records are parsed like any other RR (their "class" field
 * is just the UDP size, harmless to store) so they don't disrupt the
 * count/offset walk, but are otherwise ignored by every caller. */
static int parse_rrs(const uint8_t *msg, size_t msg_len, size_t *off, int count, rr_t *out, int max_rrs) {
    int n = 0;
    for (int i = 0; i < count && n < max_rrs; i++) {
        int next = parse_name(msg, msg_len, *off, out[n].name, sizeof(out[n].name));
        if (next < 0) return -1;
        size_t o = (size_t)next;
        if (o + 10 > msg_len) return -1;
        out[n].type  = (uint16_t)((msg[o] << 8) | msg[o + 1]);
        out[n].class = (uint16_t)((msg[o + 2] << 8) | msg[o + 3]);
        out[n].ttl   = ((uint32_t)msg[o + 4] << 24) | ((uint32_t)msg[o + 5] << 16) |
                       ((uint32_t)msg[o + 6] << 8) | msg[o + 7];
        out[n].rdlen = (uint16_t)((msg[o + 8] << 8) | msg[o + 9]);
        o += 10;
        if (o + out[n].rdlen > msg_len) return -1;
        out[n].rdata_off = o;
        o += out[n].rdlen;
        *off = o;
        n++;
    }
    return n;
}

static int parse_message(const uint8_t *buf, size_t n, uint16_t sent_id, const char *sent_qname, parsed_t *out) {
    if (n < 12) return -1;
    uint16_t got_id = (uint16_t)((buf[0] << 8) | buf[1]);
    if (got_id != sent_id) return -1;                               /* anti-spoof: wrong transaction ID */

    char echoed[256];
    int qend = parse_name(buf, n, 12, echoed, sizeof(echoed));
    if (qend < 0) return -1;
    if (strcasecmp(echoed, sent_qname) != 0) return -1;              /* question doesn't match at all */
    if (strcmp(echoed, sent_qname) != 0) return -1;                  /* anti-spoof: 0x20 case mismatch */

    memcpy(out->msg, buf, n);
    out->msg_len = n;
    uint16_t flags = (uint16_t)((buf[2] << 8) | buf[3]);
    out->rcode = flags & 0xF;
    out->tc = (flags & 0x0200) != 0;
    out->aa = (flags & 0x0400) != 0;
    uint16_t qdc = (uint16_t)((buf[4] << 8) | buf[5]);
    uint16_t anc = (uint16_t)((buf[6] << 8) | buf[7]);
    uint16_t nsc = (uint16_t)((buf[8] << 8) | buf[9]);
    uint16_t arc = (uint16_t)((buf[10] << 8) | buf[11]);

    size_t off = (size_t)qend + 4;
    for (int i = 1; i < qdc; i++) {
        int nx = parse_name(buf, n, off, echoed, sizeof(echoed));
        if (nx < 0) return -1;
        off = (size_t)nx + 4;
    }
    out->n_answers = parse_rrs(buf, n, &off, anc, out->answers, MAX_RRS);
    if (out->n_answers < 0) return -1;
    out->n_authority = parse_rrs(buf, n, &off, nsc, out->authority, MAX_RRS);
    if (out->n_authority < 0) return -1;
    out->n_additional = parse_rrs(buf, n, &off, arc, out->additional, MAX_RRS);
    if (out->n_additional < 0) return -1;
    return 0;
}

static int wait_fd(int fd, short ev, int ms) {
    struct pollfd p = { .fd = fd, .events = ev };
    int r;
    do { r = poll(&p, 1, ms); } while (r < 0 && errno == EINTR);
    return r > 0 && (p.revents & ev);
}

/* Opt-in diagnostic logging for exactly one question: when a root-hints
 * resolution fails, WHERE did it fail (ran out of candidates to try at a
 * hop? ran out of the overall time budget? hit the glue-less-NS depth
 * limit? the CNAME chain limit?) - normal operation (including ordinary,
 * expected NXDOMAINs for ad/tracker/DGA domains) stays silent; this is off
 * unless asked for, since root-hints mode treats every query this way and
 * logging on every miss would otherwise be very noisy. ZH_ITER_DEBUG=1,
 * output goes to stderr (journalctl -u zchg-hole under systemd). */
static int iter_debug(void) {
    static int cached = -1;
    if (cached < 0) { const char *e = getenv("ZH_ITER_DEBUG"); cached = (e && *e && strcmp(e, "0") != 0); }
    return cached;
}

/* Why a DNSSEC answer was judged bogus (or a delegation insecure) - same
 * opt-in switch as the rest of this module's diagnostics, ZH_ITER_DEBUG=1. */
#define DNSSEC_WHY(...) do { if (iter_debug()) { fprintf(stderr, "[ZH-DNSSEC] " __VA_ARGS__); fputc('\n', stderr); } } while (0)

/* How long the NEXT network wait may take: capped by both the fixed
 * per-attempt ceiling and whatever's left of this whole resolution's
 * overall budget (see ZH_ITER_BUDGET_MS) - 0 means the budget is already
 * gone and the caller should not even open a socket. */
static int time_left_ms(uint64_t deadline_ms) {
    uint64_t now = zh_now_ms();
    if (now >= deadline_ms) return 0;
    uint64_t left = deadline_ms - now;
    return left > (uint64_t)ZH_ITER_TIMEOUT_MS ? ZH_ITER_TIMEOUT_MS : (int)left;
}

static int query_tcp(const char *ip, const char *qname, uint16_t qtype, int want_dnssec, parsed_t *out,
                     uint64_t deadline_ms) {
    int ms = time_left_ms(deadline_ms);
    if (ms <= 0) return -1;
    struct sockaddr_storage sa; socklen_t sal = 0;
    if (!sa_from(ip, &sa, &sal)) return -1;
    int fd = socket(sa.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);

    int rc = connect(fd, (struct sockaddr *)&sa, sal);
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc != 0) {
        int err = 0; socklen_t el = sizeof(err);
        if (!wait_fd(fd, POLLOUT, time_left_ms(deadline_ms)) || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) {
            close(fd); return -1;
        }
    }

    uint16_t sent_id; char sent_qname[256]; uint8_t qbuf[320 + 16];
    size_t qlen = build_query(qname, qtype, want_dnssec, &sent_id, sent_qname, sizeof(sent_qname), qbuf + 2, sizeof(qbuf) - 2);
    if (qlen == 0) { close(fd); return -1; }
    qbuf[0] = (uint8_t)(qlen >> 8); qbuf[1] = (uint8_t)qlen;

    size_t total = qlen + 2, sent = 0;
    while (sent < total) {
        if (!wait_fd(fd, POLLOUT, time_left_ms(deadline_ms))) { close(fd); return -1; }
        ssize_t w = send(fd, qbuf + sent, total - sent, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EAGAIN || errno == EINTR) continue; close(fd); return -1; }
        sent += (size_t)w;
    }

    uint8_t lenbuf[2]; size_t got = 0;
    while (got < 2) {
        if (!wait_fd(fd, POLLIN, time_left_ms(deadline_ms))) { close(fd); return -1; }
        ssize_t r = recv(fd, lenbuf + got, 2 - got, 0);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    size_t mlen = ((size_t)lenbuf[0] << 8) | lenbuf[1];
    if (mlen == 0 || mlen > sizeof(out->msg)) { close(fd); return -1; }

    uint8_t buf[ZH_ITER_TCP_MSGBUF]; got = 0;
    while (got < mlen) {
        if (!wait_fd(fd, POLLIN, time_left_ms(deadline_ms))) { close(fd); return -1; }
        ssize_t r = recv(fd, buf + got, mlen - got, 0);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return parse_message(buf, mlen, sent_id, sent_qname, out);
}

/* Send one query to (ip,53) over UDP with a timeout; if truncated, retry
 * the same question over TCP automatically. Returns 0 on a trustworthy
 * response, -1 on any failure - caller tries the next candidate server.
 * `deadline_ms` is this whole resolution's overall wall-clock ceiling
 * (zh_now_ms()-based, see ZH_ITER_BUDGET_MS); the actual per-attempt wait
 * is whichever of that or ZH_ITER_TIMEOUT_MS is shorter, so a resolution
 * that's almost out of time doesn't blow through its deadline on one more
 * full-length attempt. */
static int query_one(const char *ip, const char *qname, uint16_t qtype, int want_dnssec, parsed_t *out,
                     uint64_t deadline_ms) {
    int ms = time_left_ms(deadline_ms);
    if (ms <= 0) return -1;
    struct sockaddr_storage sa; socklen_t sal = 0;
    if (!sa_from(ip, &sa, &sal)) return -1;
    int fd = socket(sa.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint16_t sent_id; char sent_qname[256]; uint8_t qbuf[320 + 16];
    size_t qlen = build_query(qname, qtype, want_dnssec, &sent_id, sent_qname, sizeof(sent_qname), qbuf, sizeof(qbuf));
    if (qlen == 0) { close(fd); return -1; }

    if (sendto(fd, qbuf, qlen, 0, (struct sockaddr *)&sa, sal) != (ssize_t)qlen) { close(fd); return -1; }

    uint8_t buf[ZH_ITER_UDP_MSGBUF];
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    if (n < 12) return -1;

    if (parse_message(buf, (size_t)n, sent_id, sent_qname, out) != 0) return -1;
    if (out->tc) return query_tcp(ip, qname, qtype, want_dnssec, out, deadline_ms);
    return 0;
}

/* ---- DNSSEC chain-of-trust state, threaded through the hop loop ---------- *
 *
 * Hardened semantics (what "Recursive + DNSSEC (hardened)" promises, and
 * what Unbound's harden-* defaults do): once the chain is secure at some
 * zone, the only way it may stop being secure further down is a
 * cryptographically PROVEN insecure delegation - a signed NSEC/NSEC3 denial
 * of the child's DS, or a DS RRset that only names algorithms/digests this
 * validator doesn't implement (RFC 4035 section 5.2). Anything else - a DS
 * that's missing with no proof, a DS whose child DNSKEY can't be fetched or
 * doesn't match, a root key set that can't be fetched, an answer or denial
 * with no valid signature - is BOGUS and the query SERVFAILs. The previous
 * logic treated most of those as "insecure", which let an on-path attacker
 * strip DNSSEC from any signed zone just by dropping records. */
typedef struct {
    int enabled;         /* ZH_DNSSEC=1 */
    int secure;          /* chain down to the CURRENT zone is proven intact */
    int bogus;           /* explicit validation failure seen somewhere in the chain */
    char zone[256];      /* name of the zone st.keys belongs to ("" = root) */
    zh_rr_t keys[ZH_DNSSEC_MAX_KEYS]; int n_keys;   /* validated keyset of the current zone */
    zh_rr_t ds[ZH_DNSSEC_MAX_DS];     int n_ds;     /* pending DS for the next (child) zone, if any */
} dnssec_state_t;

#define ZH_ALG_RSASHA256       8
#define ZH_ALG_ECDSAP256SHA256 13

static void rr_from(const parsed_t *p, const rr_t *r, zh_rr_t *out) {
    memcpy(out->name, r->name, sizeof(out->name));
    out->type = r->type; out->class = r->class; out->ttl = r->ttl;
    out->rdata = p->msg + r->rdata_off; out->rdlen = r->rdlen;
}

/* RFC 4034 section 6.2 (as amended by RFC 6840 section 5.1): for the
 * types whose rdata embeds domain names, the signed form of that rdata has
 * those names uncompressed and lowercased. The bytes on the wire may be
 * neither (MX/NS/CNAME/SOA/PTR targets are routinely compressed against
 * the rest of the message), so verifying over the raw rdata failed for
 * every CNAME, MX, NS, SOA and PTR answer. This rebuilds the canonical
 * rdata into a per-thread arena; other types are passed through as-is. */
static __thread uint8_t g_canon_arena[16384];
static __thread size_t  g_canon_used;

static void canon_reset(void) { g_canon_used = 0; }

static int canon_name_into(const parsed_t *p, size_t off, size_t end, uint8_t *dst, size_t cap, size_t *dpos, size_t *next_off) {
    char nm[256];
    int nx = parse_name(p->msg, p->msg_len, off, nm, sizeof(nm));
    if (nx < 0 || (size_t)nx > end) return -1;
    const char *s = nm;
    while (*s) {
        const char *d = strchr(s, '.');
        size_t l = d ? (size_t)(d - s) : strlen(s);
        if (l == 0 || l > 63 || *dpos + 1 + l > cap) return -1;
        dst[(*dpos)++] = (uint8_t)l;
        for (size_t i = 0; i < l; i++) dst[(*dpos)++] = (uint8_t)tolower((unsigned char)s[i]);
        s += l; if (*s == '.') s++;
    }
    if (*dpos + 1 > cap) return -1;
    dst[(*dpos)++] = 0;
    *next_off = (size_t)nx;
    return 0;
}

static void rr_from(const parsed_t *p, const rr_t *r, zh_rr_t *out);

static void rr_from_canon(const parsed_t *p, const rr_t *r, zh_rr_t *out) {
    rr_from(p, r, out);
    int lead = -1, names = 0;
    switch (r->type) {
        case RRTYPE_NS: case RRTYPE_CNAME: case 12 /* PTR */: case 39 /* DNAME */: lead = 0; names = 1; break;
        case 15 /* MX */: case 18 /* AFSDB */: case 21 /* RT */: case 36 /* KX */: lead = 2; names = 1; break;
        case 33 /* SRV */: lead = 6; names = 1; break;
        case 6 /* SOA */: lead = 0; names = 2; break;
        default: return;
    }
    size_t cap = sizeof(g_canon_arena) - g_canon_used;
    uint8_t *dst = g_canon_arena + g_canon_used;
    size_t dpos = 0, off = r->rdata_off, end = r->rdata_off + r->rdlen;
    if ((size_t)lead > cap || off + (size_t)lead > end) return;
    memcpy(dst, p->msg + off, (size_t)lead); dpos = (size_t)lead; off += (size_t)lead;
    for (int k = 0; k < names; k++)
        if (canon_name_into(p, off, end, dst, cap, &dpos, &off) != 0) return;   /* leave raw: will simply fail to verify */
    if (off > end || dpos + (end - off) > cap) return;
    memcpy(dst + dpos, p->msg + off, end - off); dpos += end - off;
    out->rdata = dst; out->rdlen = (uint16_t)dpos;
    g_canon_used += dpos;
}

/* name == zone, or name is inside zone ("" is the root and contains everything) */
static int name_is_under(const char *name, const char *zone) {
    if (!zone[0]) return 1;
    size_t nl = strlen(name), zl = strlen(zone);
    if (nl < zl) return 0;
    if (strcasecmp(name + (nl - zl), zone) != 0) return 0;
    return nl == zl || name[nl - zl - 1] == '.';
}

static int label_count(const char *name) {
    if (!name[0]) return 0;
    int n = 1;
    for (const char *p = name; *p; p++) if (*p == '.') n++;
    return n;
}

/* The ancestor of `target` that is exactly one label below `zone`
 * (target must be strictly under zone). */
static void child_toward(const char *zone, const char *target, char *out, size_t cap) {
    int want = label_count(zone) + 1, have = label_count(target);
    const char *p = target;
    while (have > want) { const char *d = strchr(p, '.'); if (!d) break; p = d + 1; have--; }
    snprintf(out, cap, "%s", p);
}

/* Signer name of an RRSIG (rdata offset 18, uncompressed by spec), dotted. */
static int rrsig_signer(const uint8_t *rd, uint16_t rdlen, char *out, size_t cap) {
    size_t off = 18, pos = 0;
    if (rdlen < 19) return -1;
    while (off < rdlen) {
        uint8_t l = rd[off];
        if (l == 0) { out[pos] = '\0'; return 0; }
        if ((l & 0xC0) || off + 1 + l > rdlen) return -1;
        if (pos) { if (pos + 1 >= cap) return -1; out[pos++] = '.'; }
        if (pos + l >= cap) return -1;
        memcpy(out + pos, rd + off + 1, l); pos += l;
        off += 1 + l;
    }
    return -1;
}

static uint16_t rrsig_covered(const parsed_t *p, const rr_t *r) {
    if (r->rdlen < 2) return 0;
    return (uint16_t)((p->msg[r->rdata_off] << 8) | p->msg[r->rdata_off + 1]);
}

/* Gather the RRset owner/type from section[] and try EVERY RRSIG covering
 * it (a zone mid key- or algorithm-rollover legitimately carries more than
 * one) against keys[]; 1 if any verifies. *n_set gets the RRset size. */
static int verify_set_any_sig(const parsed_t *p, const rr_t *sec, int n_sec, const char *owner,
                              uint16_t type, const zh_rr_t *keys, int n_keys, int *n_set) {
    zh_rr_t set[ZH_DNSSEC_MAX_RRS]; int ns = 0;
    canon_reset();
    for (int i = 0; i < n_sec && ns < ZH_DNSSEC_MAX_RRS; i++)
        if (sec[i].type == type && strcasecmp(sec[i].name, owner) == 0) rr_from_canon(p, &sec[i], &set[ns++]);
    if (n_set) *n_set = ns;
    if (ns == 0) return 0;
    for (int i = 0; i < n_sec; i++) {
        if (sec[i].type != RRTYPE_RRSIG || strcasecmp(sec[i].name, owner) != 0) continue;
        if (rrsig_covered(p, &sec[i]) != type) continue;
        zh_rr_t sig; rr_from(p, &sec[i], &sig);
        if (zh_dnssec_verify_rrset(&sig, set, ns, keys, n_keys)) return 1;
    }
    return 0;
}

/* Signer of the first RRSIG in sec[] covering owner/type (or, with
 * owner==NULL, of any RRSIG at all) - tells us which zone the server
 * actually answered from, which is how a zone cut is noticed when the
 * same server is authoritative for both parent and child (no referral is
 * ever sent then: e.g. nic.cz is served by the .cz servers themselves). */
static int find_signer(const parsed_t *p, const rr_t *sec, int n_sec, const char *owner, uint16_t type,
                       char *out, size_t cap) {
    for (int i = 0; i < n_sec; i++) {
        if (sec[i].type != RRTYPE_RRSIG) continue;
        if (owner && (strcasecmp(sec[i].name, owner) != 0 || rrsig_covered(p, &sec[i]) != type)) continue;
        if (rrsig_signer(p->msg + sec[i].rdata_off, sec[i].rdlen, out, cap) == 0) return 0;
    }
    return -1;
}

/* ---- validated-zone cache ---------------------------------------------------
 * Every resolution used to re-walk the whole chain of trust from the root:
 * root DNSKEY, TLD DS + DNSKEY, domain DS + DNSKEY - for every query and
 * again for every CNAME link - which alone blew the time budget for
 * ordinary CNAME'd sites. This remembers, per zone, either its validated
 * DNSKEY set (secure) or that its delegation was PROVEN insecure, for
 * min(record TTL, ZH_KC_MAX_TTL). Only results that were fully proven are
 * stored; nothing bogus or merely unreachable is ever cached. */
#define ZH_KC_SLOTS     256
#define ZH_KC_MAX_TTL   3600
#define ZH_KC_KEYBYTES  1024
typedef struct {
    char     zone[256];
    int      used, secure, n_keys;
    uint64_t expires_ms;
    uint16_t rdlen[ZH_DNSSEC_MAX_KEYS];
    uint32_t ttl;
    uint8_t  rdata[ZH_DNSSEC_MAX_KEYS][ZH_KC_KEYBYTES];
} kc_entry_t;
static kc_entry_t      g_kc[ZH_KC_SLOTS];
static pthread_mutex_t g_kc_mx = PTHREAD_MUTEX_INITIALIZER;

static unsigned kc_slot(const char *zone) {
    unsigned h = 5381;
    for (const char *p = zone; *p; p++) h = h * 33 + (unsigned)tolower((unsigned char)*p);
    return h % ZH_KC_SLOTS;
}

/* 1 = secure (st->keys/n_keys/zone filled), 0 = proven insecure, -1 = miss */
static int kc_get(const char *zone, dnssec_state_t *st) {
    static __thread uint8_t arena[ZH_DNSSEC_MAX_KEYS][ZH_KC_KEYBYTES];
    int rc = -1;
    pthread_mutex_lock(&g_kc_mx);
    kc_entry_t *e = &g_kc[kc_slot(zone)];
    if (e->used && strcasecmp(e->zone, zone) == 0 && zh_now_ms() < e->expires_ms) {
        rc = e->secure;
        if (e->secure) {
            for (int i = 0; i < e->n_keys; i++) {
                memcpy(arena[i], e->rdata[i], e->rdlen[i]);
                memset(&st->keys[i], 0, sizeof(st->keys[i]));
                snprintf(st->keys[i].name, sizeof(st->keys[i].name), "%s", zone);
                st->keys[i].type = RRTYPE_DNSKEY; st->keys[i].class = 1; st->keys[i].ttl = e->ttl;
                st->keys[i].rdata = arena[i]; st->keys[i].rdlen = e->rdlen[i];
            }
            st->n_keys = e->n_keys;
            snprintf(st->zone, sizeof(st->zone), "%s", zone);
        }
    }
    pthread_mutex_unlock(&g_kc_mx);
    return rc;
}

static void kc_put(const char *zone, int secure, const zh_rr_t *keys, int n_keys, uint32_t ttl) {
    if (ttl > ZH_KC_MAX_TTL) ttl = ZH_KC_MAX_TTL;
    if (ttl == 0) return;
    for (int i = 0; secure && i < n_keys; i++) if (keys[i].rdlen > ZH_KC_KEYBYTES) return;
    pthread_mutex_lock(&g_kc_mx);
    kc_entry_t *e = &g_kc[kc_slot(zone)];
    memset(e, 0, offsetof(kc_entry_t, rdata));
    snprintf(e->zone, sizeof(e->zone), "%s", zone);
    e->secure = secure;
    e->ttl = ttl;
    e->n_keys = secure ? n_keys : 0;
    for (int i = 0; i < e->n_keys; i++) { e->rdlen[i] = keys[i].rdlen; memcpy(e->rdata[i], keys[i].rdata, keys[i].rdlen); }
    e->expires_ms = zh_now_ms() + (uint64_t)ttl * 1000u;
    e->used = 1;
    pthread_mutex_unlock(&g_kc_mx);
}

/* ---- delegation cache -----------------------------------------------------
 * zone -> addresses of its nameservers, learned from referrals actually
 * followed. Lets a resolution start at the deepest zone already known
 * instead of at the root every time (and makes the nested glue-less NS
 * address lookups cheap), which is what keeps a recursive resolver's
 * latency close to a forwarder's once it's warm. Only consulted for a
 * DNSSEC resolution when the zone's validation state is cached too (so
 * the chain of trust is never skipped, just not recomputed). */
#define ZH_DC_SLOTS 1024
typedef struct {
    char     zone[256];
    int      used, n;
    uint64_t expires_ms;
    char     ips[ZH_ITER_MAX_NEXT][ZH_IPLEN];
} dc_entry_t;
static dc_entry_t      g_dc[ZH_DC_SLOTS];
static pthread_mutex_t g_dc_mx = PTHREAD_MUTEX_INITIALIZER;

static void dc_put(const char *zone, const char ips[][ZH_IPLEN], int n, uint32_t ttl) {
    if (!zone[0] || n <= 0) return;
    if (ttl > ZH_KC_MAX_TTL) ttl = ZH_KC_MAX_TTL;
    if (ttl < 30) ttl = 30;
    pthread_mutex_lock(&g_dc_mx);
    dc_entry_t *e = &g_dc[kc_slot(zone) % ZH_DC_SLOTS];
    snprintf(e->zone, sizeof(e->zone), "%s", zone);
    e->n = n > ZH_ITER_MAX_NEXT ? ZH_ITER_MAX_NEXT : n;
    for (int i = 0; i < e->n; i++) { memcpy(e->ips[i], ips[i], sizeof(e->ips[i])); e->ips[i][15] = '\0'; }
    e->expires_ms = zh_now_ms() + (uint64_t)ttl * 1000u;
    e->used = 1;
    pthread_mutex_unlock(&g_dc_mx);
}

static int dc_get(const char *zone, char ips[][ZH_IPLEN]) {
    int n = 0;
    pthread_mutex_lock(&g_dc_mx);
    dc_entry_t *e = &g_dc[kc_slot(zone) % ZH_DC_SLOTS];
    if (e->used && strcasecmp(e->zone, zone) == 0 && zh_now_ms() < e->expires_ms) {
        n = e->n;
        for (int i = 0; i < n; i++) snprintf(ips[i], 16, "%s", e->ips[i]);
    }
    pthread_mutex_unlock(&g_dc_mx);
    return n;
}

/* Fetch zonename's DNSKEY RRset from one of servers[] and check it against
 * whichever secure entry point applies (the built-in root anchor if
 * zonename is the root, otherwise st->ds collected at the referral into
 * this zone). The DNSKEY RRset must be signed by a key that is ITSELF tied
 * to the DS/anchor - verifying with any key in the set and then separately
 * checking that some key matches would accept a set an attacker padded
 * with a key of their own and signed with it. On success st->keys/n_keys/
 * zone hold the validated keyset and this returns 1. Every failure here is
 * -1 (bogus): the caller only gets here once the parent has proven the
 * child IS signed, so "no keys", "no signature", "unreachable" or "doesn't
 * match" can never mean insecure. */
static int fetch_and_validate_keys(const char **servers, int n_servers, const char *zonename,
                                   dnssec_state_t *st, int is_root, uint64_t deadline_ms) {
    /* Cached keys are only reusable for a non-root zone when they were
     * reached through the same DS we hold now; simplest correct rule:
     * the cache is consulted by the callers BEFORE the DS step, so here
     * only the root (whose anchor never changes at runtime) short-cuts. */
    if (is_root && kc_get("", st) == 1) return 1;
    parsed_t *p = (parsed_t *)malloc(sizeof(parsed_t));
    if (!p) return -1;
    int ok = 0;
    for (int i = 0; i < n_servers && i < ZH_ITER_SERVERS_PER_HOP; i++)
        if (query_one(servers[i], is_root ? "." : zonename, RRTYPE_DNSKEY, 1, p, deadline_ms) == 0) { ok = 1; break; }
    if (!ok || p->rcode != 0 || p->n_answers == 0) { DNSSEC_WHY("BOGUS '%s': DNSKEY fetch failed (ok=%d)", zonename, ok); free(p); return -1; }

    zh_rr_t keyset[ZH_DNSSEC_MAX_KEYS]; int nk = 0;
    for (int i = 0; i < p->n_answers && nk < ZH_DNSSEC_MAX_KEYS; i++)
        if (p->answers[i].type == RRTYPE_DNSKEY && strcasecmp(p->answers[i].name, zonename) == 0)
            rr_from(p, &p->answers[i], &keyset[nk++]);
    if (nk == 0) { DNSSEC_WHY("BOGUS '%s': no DNSKEY records", zonename); free(p); return -1; }

    zh_rr_t anchored[ZH_DNSSEC_MAX_KEYS]; int na = 0;
    for (int i = 0; i < nk; i++) {
        int a = is_root ? zh_dnssec_is_trust_anchor(&keyset[i])
                        : (st->n_ds > 0 && zh_dnssec_ds_matches_key(&keyset[i], st->ds, st->n_ds) >= 0);
        if (a) anchored[na++] = keyset[i];
    }
    int verified = na > 0;
    if (verified) {
        verified = 0;
        for (int i = 0; i < p->n_answers && !verified; i++) {
            if (p->answers[i].type != RRTYPE_RRSIG || strcasecmp(p->answers[i].name, zonename) != 0) continue;
            if (rrsig_covered(p, &p->answers[i]) != RRTYPE_DNSKEY) continue;
            zh_rr_t sig; rr_from(p, &p->answers[i], &sig);
            verified = zh_dnssec_verify_rrset(&sig, keyset, nk, anchored, na);
        }
    }
    if (!verified) { DNSSEC_WHY("BOGUS '%s': DNSKEY set not signed by a key matching the %s (%d of %d keys anchored)", zonename, is_root ? "trust anchor" : "parent DS", na, nk); free(p); return -1; }

    /* zh_rr_t.rdata points into p->msg, which is freed below: keep our own
     * copy of each key's rdata in a per-state arena so st->keys outlives it. */
    static __thread uint8_t arena[2][ZH_DNSSEC_MAX_KEYS][1024];
    static __thread int flip;
    flip ^= 1;
    for (int i = 0; i < nk; i++) {
        if (keyset[i].rdlen > sizeof(arena[0][0])) { free(p); return -1; }
        memcpy(arena[flip][i], keyset[i].rdata, keyset[i].rdlen);
        st->keys[i] = keyset[i];
        st->keys[i].rdata = arena[flip][i];
    }
    st->n_keys = nk;
    snprintf(st->zone, sizeof(st->zone), "%s", zonename);
    {
        uint32_t ttl = ZH_KC_MAX_TTL;
        for (int i = 0; i < nk; i++) if (keyset[i].ttl < ttl) ttl = keyset[i].ttl;
        kc_put(zonename, 1, st->keys, nk, ttl);
    }
    free(p);
    return 1;
}

/* Does this DS RRset name at least one key this validator can actually
 * check (algorithm 8/13, digest SHA-1/SHA-256)? If not, RFC 4035 section
 * 5.2 says treat the child as insecure, not bogus. */
static int ds_set_usable(const zh_rr_t *ds, int n) {
    for (int i = 0; i < n; i++) {
        if (ds[i].rdlen < 4) continue;
        uint8_t alg = ds[i].rdata[2], dt = ds[i].rdata[3];
        if ((alg == ZH_ALG_RSASHA256 || alg == ZH_ALG_ECDSAP256SHA256) && (dt == 1 || dt == 2)) return 1;
    }
    return 0;
}

/* Establish the DS state for child_zone, whose parent is st->zone (secure).
 * Looks in the referral first (signed parents put DS - or the NSEC/NSEC3
 * proving there is none - right in the referral's authority section),
 * then asks the parent explicitly. Returns:
 *    1  DS found, verified with the parent's keys, usable: st->ds filled
 *    0  proven insecure (verified denial of DS, or only unusable algorithms)
 *   -1  bogus (no DS and no proof, bad signature, unreachable parent) */
static int collect_child_ds(const parsed_t *ref, const char **parent_servers, int n_parent_servers,
                            const char *child_zone, dnssec_state_t *st, uint64_t deadline_ms) {
    st->n_ds = 0;
    const parsed_t *src = NULL; const rr_t *sec = NULL; int nsec = 0;
    parsed_t *dq = NULL;
    int rc = -1;

    if (ref) {
        int has_ds = 0;
        for (int i = 0; i < ref->n_authority; i++)
            if (ref->authority[i].type == RRTYPE_DS && strcasecmp(ref->authority[i].name, child_zone) == 0) { has_ds = 1; break; }
        if (has_ds) { src = ref; sec = ref->authority; nsec = ref->n_authority; }
        else {
            /* signed referral to an unsigned child: proof of no DS is inline */
            zh_rr_t auth[ZH_DNSSEC_MAX_RRS]; int na = 0;
            for (int i = 0; i < ref->n_authority && na < ZH_DNSSEC_MAX_RRS; i++) rr_from(ref, &ref->authority[i], &auth[na++]);
            if (zh_dnssec_denial_proven(child_zone, RRTYPE_DS, auth, na, st->keys, st->n_keys)) return 0;
        }
    }
    if (!src) {
        dq = (parsed_t *)malloc(sizeof(parsed_t));
        if (!dq) return -1;
        int ok = 0;
        for (int i = 0; i < n_parent_servers && i < ZH_ITER_SERVERS_PER_HOP; i++)
            if (query_one(parent_servers[i], child_zone, RRTYPE_DS, 1, dq, deadline_ms) == 0) { ok = 1; break; }
        if (!ok || (dq->rcode != 0 && dq->rcode != 3)) { DNSSEC_WHY("BOGUS '%s': DS query to parent '%s' failed", child_zone, st->zone); goto out; }          /* unreachable / SERVFAIL: can't prove anything */
        int nds = 0;
        for (int i = 0; i < dq->n_answers; i++)
            if (dq->answers[i].type == RRTYPE_DS && strcasecmp(dq->answers[i].name, child_zone) == 0) nds++;
        if (nds == 0) {
            zh_rr_t auth[ZH_DNSSEC_MAX_RRS]; int na = 0;
            for (int i = 0; i < dq->n_authority && na < ZH_DNSSEC_MAX_RRS; i++) rr_from(dq, &dq->authority[i], &auth[na++]);
            rc = zh_dnssec_denial_proven(child_zone, RRTYPE_DS, auth, na, st->keys, st->n_keys) ? 0 : -1;
            if (rc < 0) DNSSEC_WHY("BOGUS '%s': no DS and no valid proof of its absence from '%s'", child_zone, st->zone);
            goto out;
        }
        src = dq; sec = dq->answers; nsec = dq->n_answers;
    }

    {
        int nds = 0;
        if (!verify_set_any_sig(src, sec, nsec, child_zone, RRTYPE_DS, st->keys, st->n_keys, &nds)) {
            DNSSEC_WHY("BOGUS '%s': DS RRset (%d) not validly signed by '%s'", child_zone, nds, st->zone);
            rc = -1; goto out;
        }
        /* The DS rdata must outlive dq, so copy it out. */
        static __thread uint8_t ds_arena[ZH_DNSSEC_MAX_DS][128];
        int n = 0;
        for (int i = 0; i < nsec && n < ZH_DNSSEC_MAX_DS; i++) {
            if (sec[i].type != RRTYPE_DS || strcasecmp(sec[i].name, child_zone) != 0) continue;
            if (sec[i].rdlen > sizeof(ds_arena[0])) continue;
            rr_from(src, &sec[i], &st->ds[n]);
            memcpy(ds_arena[n], st->ds[n].rdata, st->ds[n].rdlen);
            st->ds[n].rdata = ds_arena[n];
            n++;
        }
        st->n_ds = n;
        rc = ds_set_usable(st->ds, n) ? 1 : 0;
    }
out:
    free(dq);
    return rc;
}

/* Walk the validated chain from st->zone down to `target` (a zone the
 * server answered from without ever sending us a referral to it), one
 * label at a time, using the servers that just answered - they are
 * authoritative for the parent as well, or they couldn't have answered
 * for the child. Each intermediate name is either a real zone cut (DS
 * found -> its DNSKEY must validate), not a cut at all (DS denied: carry
 * on to the next label), or, at `target` itself, a proven-insecure cut.
 * Returns 1 secure at target, 0 proven insecure, -1 bogus. */
static int descend_to(const char **servers, int n_servers, const char *target,
                      dnssec_state_t *st, uint64_t deadline_ms) {
    if (!name_is_under(target, st->zone)) return -1;   /* answer signed by a zone that isn't ours below this point */
    while (strcasecmp(st->zone, target) != 0) {
        char next[256];
        child_toward(st->zone, target, next, sizeof(next));
        int cached = kc_get(next, st);
        if (cached == 1) continue;                      /* st->zone is now `next` */
        if (cached == 0) return 0;
        int rc = collect_child_ds(NULL, servers, n_servers, next, st, deadline_ms);
        if (rc < 0) return -1;
        if (rc == 0) {
            if (strcasecmp(next, target) == 0) { kc_put(next, 0, NULL, 0, 900); return 0; }   /* parent proves target unsigned */
            snprintf(st->zone, sizeof(st->zone), "%s", next);   /* not a cut: same keys, one label deeper */
            continue;
        }
        if (fetch_and_validate_keys(servers, n_servers, next, st, 0, deadline_ms) != 1) return -1;
    }
    return 1;
}

/* A referral is only followed into a zone that is strictly below the zone
 * we just asked, and that still contains the name being resolved - any
 * other "referral" is a lame/poisoned response (RFC 5452 bailiwick rules). */
static int referral_target(const parsed_t *p, const char *qname, const char *cur_zone, char *out, size_t cap) {
    for (int i = 0; i < p->n_authority; i++) {
        if (p->authority[i].type != RRTYPE_NS) continue;
        const char *z = p->authority[i].name;
        if (strcasecmp(z, cur_zone) == 0) continue;
        if (!name_is_under(z, cur_zone) || !name_is_under(qname, z)) continue;
        snprintf(out, cap, "%s", z);
        return 1;
    }
    return 0;
}

/* Validate a terminal response against the chain. Sets *ad / st->bogus. */
static void validate_terminal(const char **servers, int n_servers, const char *qname, uint16_t qtype,
                              const parsed_t *p, dnssec_state_t *st, int *ad, uint64_t deadline_ms) {
    if (p->rcode != 0 && p->rcode != 3) return;        /* SERVFAIL/REFUSED: nothing to validate, rcode speaks */

    /* What does this answer claim to be? A qtype RRset at qname, else a
     * CNAME at qname (the chase then validates the target separately). */
    uint16_t want = qtype;
    int have = 0;
    if (p->rcode == 0) {
        for (int i = 0; i < p->n_answers; i++)
            if (p->answers[i].type == qtype && strcasecmp(p->answers[i].name, qname) == 0) { have = 1; break; }
        if (!have)
            for (int i = 0; i < p->n_answers; i++)
                if (p->answers[i].type == RRTYPE_CNAME && strcasecmp(p->answers[i].name, qname) == 0) { have = 1; want = RRTYPE_CNAME; break; }
    }

    char signer[256];
    int got_signer = have ? find_signer(p, p->answers, p->n_answers, qname, want, signer, sizeof(signer))
                          : find_signer(p, p->authority, p->n_authority, NULL, 0, signer, sizeof(signer));
    if (got_signer != 0) { DNSSEC_WHY("BOGUS '%s'/%u: unsigned %s from signed zone '%s'", qname, qtype, have ? "answer" : "denial", st->zone); st->bogus = 1; return; }    /* secure zone, unsigned answer/denial */
    if (strcasecmp(signer, st->zone) != 0) {
        if (!name_is_under(qname, signer)) { DNSSEC_WHY("BOGUS '%s': signed by unrelated zone '%s'", qname, signer); st->bogus = 1; return; }
        int rc = descend_to(servers, n_servers, signer, st, deadline_ms);
        if (rc < 0) { st->bogus = 1; return; }
        if (rc == 0) { st->secure = 0; return; }       /* proven-insecure zone: plain answer, no AD */
    }

    if (have) {
        if (verify_set_any_sig(p, p->answers, p->n_answers, qname, want, st->keys, st->n_keys, NULL)) *ad = 1;
        else { DNSSEC_WHY("BOGUS '%s'/%u: signature over the answer does not verify with '%s' keys", qname, want, st->zone); st->bogus = 1; }
    } else {
        zh_rr_t auth[ZH_DNSSEC_MAX_RRS]; int na = 0;
        for (int i = 0; i < p->n_authority && na < ZH_DNSSEC_MAX_RRS; i++) rr_from(p, &p->authority[i], &auth[na++]);
        if (zh_dnssec_denial_proven(qname, qtype, auth, na, st->keys, st->n_keys)) *ad = 1;
        else { DNSSEC_WHY("BOGUS '%s'/%u: rcode %d with no valid NSEC/NSEC3 proof from '%s'", qname, qtype, p->rcode, st->zone); st->bogus = 1; }
    }
}

/* Resolve one name/qtype iteratively. On success fills *result with the
 * final parsed response and returns 0; *dnssec_ad is set when the answer
 * (or NXDOMAIN/NODATA) was cryptographically validated end to end, and
 * *dnssec_bogus when it must not be served (see dnssec_state_t above).
 * Returns -1 when no usable answer could be had at all. `depth` bounds the
 * nested glue-less-NS lookups; `deadline_ms` is the whole resolution's
 * wall-clock ceiling (ZH_ITER_BUDGET_MS) so one that can't complete in
 * time fails fast instead of slowly. */
/* The servers to start a walk from: the usable ones (a family this node cannot reach is left out), IPv4 and IPv6 taking turns, at most ZH_ITER_MAX_NEXT. */
static int pick_start(const char **list, int n, const char **out) {
    int a[64], b[64], na = 0, nb = 0, k = 0;
    int hints = list == ROOT_HINTS;                      /* only the built-in root list is filtered by what this node can reach */
    for (int i = 0; i < n && i < 64; i++) {
        int v6 = strchr(list[i], ':') != NULL;
        if (hints && !fam_ok(v6)) continue;
        if (v6) b[nb++] = i; else a[na++] = i;
    }
    for (int i = 0; k < ZH_ITER_MAX_NEXT && (i < na || i < nb); i++) {
        if (i < na && k < ZH_ITER_MAX_NEXT) out[k++] = list[a[i]];
        if (i < nb && k < ZH_ITER_MAX_NEXT) out[k++] = list[b[i]];
    }
    return k;
}

static int iterate(const char **start_servers, int n_start_servers, const char *qname,
                   uint16_t qtype, int want_dnssec, parsed_t *result, int *dnssec_ad, int *dnssec_bogus,
                   int depth, uint64_t deadline_ms) {
    const char *servers[ZH_ITER_MAX_NEXT];
    int n_servers = pick_start(start_servers, n_start_servers, servers);

    char next_ips[ZH_ITER_MAX_NEXT][ZH_IPLEN];
    char cur_ips[ZH_ITER_MAX_NEXT][ZH_IPLEN];   /* `servers` must not alias next_ips: the DS lookups below still
                                           * need the CURRENT zone's servers after next_ips is refilled */
    const char *next_servers[ZH_ITER_MAX_NEXT];
    char cur_zone[256] = "";          /* zone the current `servers` are authoritative for */

    dnssec_state_t st; memset(&st, 0, sizeof(st));
    st.enabled = want_dnssec;

    /* Start at the deepest ancestor of qname whose servers are cached (and,
     * for DNSSEC, whose validation state is cached too). Only when starting
     * from the real root - tests seed their own fake root and must not be
     * short-circuited by a cache. */
    int started_deep = 0;
    if (start_servers == ROOT_HINTS) {
        const char *z = qname;
        /* DS lives in the PARENT zone: never start a DS lookup at the
         * child's own servers (they'd answer an authenticated "no DS"
         * from the child's apex - wrong, and it would validate). */
        if (qtype == RRTYPE_DS) { z = strchr(qname, '.'); if (z) z++; }
        while (z && *z && !started_deep) {
            char ips[ZH_ITER_MAX_NEXT][ZH_IPLEN];
            int n = dc_get(z, ips);
            if (n > 0) {
                int kcs = want_dnssec ? kc_get(z, &st) : 1;
                if (kcs >= 0) {
                    for (int i = 0; i < n; i++) { snprintf(cur_ips[i], sizeof(cur_ips[i]), "%s", ips[i]); servers[i] = cur_ips[i]; }
                    n_servers = n;
                    snprintf(cur_zone, sizeof(cur_zone), "%s", z);
                    st.secure = want_dnssec && kcs == 1;
                    started_deep = 1;
                    break;
                }
            }
            z = strchr(z, '.');
            if (z) z++;
        }
    }
    if (want_dnssec && !started_deep) {
        /* The root key set is the trust anchor for everything: if it can't
         * be fetched and verified, nothing below can be proven, so this is
         * bogus (SERVFAIL), never a quiet fall back to "insecure". */
        int rc = fetch_and_validate_keys(servers, n_servers, "", &st, 1, deadline_ms);
        st.secure = rc == 1;
        if (rc != 1) { st.bogus = 1; *dnssec_bogus = 1; return -1; }
    }

    for (int hop = 0; hop < ZH_ITER_MAX_HOPS; hop++) {
        if (zh_now_ms() >= deadline_ms) {
            if (iter_debug()) fprintf(stderr, "[ZH-ITER] FAIL %s (depth=%d): out of time budget before hop %d\n", qname, depth, hop);
            return -1;   /* out of time - fail fast rather than start another hop */
        }
        int tried = 0, ok = 0;
        parsed_t p;
        for (int i = 0; i < n_servers && tried < ZH_ITER_SERVERS_PER_HOP; i++, tried++) {
            if (query_one(servers[i], qname, qtype, want_dnssec, &p, deadline_ms) == 0) { ok = 1; break; }
        }
        if (!ok && started_deep) {
            /* The cached servers for a zone didn't answer (renumbered, or
             * the cache only held one address): forget the shortcut and
             * walk from the root once, like a cold resolution. */
            started_deep = 0;
            n_servers = pick_start(start_servers, n_start_servers, servers);
            cur_zone[0] = '\0';
            memset(&st, 0, sizeof(st));
            st.enabled = want_dnssec;
            if (want_dnssec) {
                int rc = fetch_and_validate_keys(servers, n_servers, "", &st, 1, deadline_ms);
                st.secure = rc == 1;
                if (rc != 1) { st.bogus = 1; *dnssec_bogus = 1; return -1; }
            }
            hop = -1;
            continue;
        }
        if (!ok) {
            if (iter_debug()) fprintf(stderr, "[ZH-ITER] FAIL %s (depth=%d): no answer from %d candidate(s) at hop %d, %dms left\n",
                                      qname, depth, tried, hop, time_left_ms(deadline_ms));
            return -1;
        }

        /* Terminal unless this is a genuine referral: no answers, NOERROR,
         * not authoritative, and NS records for a zone strictly between
         * where we are and qname. (A NODATA reply carries an SOA, not NS,
         * in its authority section - the old "n_authority == 0" test sent
         * every NODATA down the referral path, where it failed.) */
        char child_zone[256] = "";
        int is_referral = p.n_answers == 0 && p.rcode == 0 && !p.aa &&
                          referral_target(&p, qname, cur_zone, child_zone, sizeof(child_zone));
        if (!is_referral) {
            *result = p;
            if (want_dnssec && st.secure && !st.bogus)
                validate_terminal(servers, n_servers, qname, qtype, &p, &st, dnssec_ad, deadline_ms);
            *dnssec_bogus = st.bogus;
            return 0;   /* terminal: success, NXDOMAIN, NODATA or other final rcode */
        }

        int n_next = 0;
        char noglue_ns[ZH_ITER_MAX_NEXT][256]; int n_noglue = 0;
        for (int i = 0; i < p.n_authority && n_next < ZH_ITER_MAX_NEXT; i++) {
            if (p.authority[i].type != RRTYPE_NS) continue;  /* only NS records drive referrals */
            if (strcasecmp(p.authority[i].name, child_zone) != 0) continue;
            char ns_name[256];
            if (parse_name(p.msg, p.msg_len, p.authority[i].rdata_off, ns_name, sizeof(ns_name)) < 0) continue;
            int found = 0;
            for (int j = 0; j < p.n_additional; j++) {
                if (strcasecmp(p.additional[j].name, ns_name) == 0 &&
                    addr_text(p.additional[j].type, p.additional[j].rdlen, p.msg + p.additional[j].rdata_off, next_ips[n_next], sizeof(next_ips[n_next]))) {
                    next_servers[n_next] = next_ips[n_next];
                    n_next++;
                    found = 1;
                    break;
                }
            }
            if (!found && n_noglue < ZH_ITER_MAX_NEXT) snprintf(noglue_ns[n_noglue++], sizeof(noglue_ns[0]), "%s", ns_name);
        }
        /* A parent zone isn't required to send glue for an NS that isn't
         * inside the zone it's delegating (common - plenty of real domains
         * are hosted with nameservers at an unrelated registrar/CDN domain)
         * - without this, every one of those would hard-fail right here.
         * Resolve a few of those NS names' own A records from scratch
         * instead, exactly like every production resolver does. Always
         * re-rooted at this whole resolution's own root (not wherever this
         * hop happens to be), since the NS name can be anywhere in the
         * tree; bounded by ZH_ITER_MAX_NS_RESOLVE_DEPTH so a pathological
         * mutual delegation (NS of A lives in B, NS of B lives in A) fails
         * this hop instead of recursing forever. */
        if (n_next == 0 && n_noglue > 0 && depth < ZH_ITER_MAX_NS_RESOLVE_DEPTH && zh_now_ms() < deadline_ms) {
            for (int i = 0; i < n_noglue && n_next < ZH_ITER_SERVERS_PER_HOP; i++) {
                parsed_t *nsp = (parsed_t *)malloc(sizeof(parsed_t));
                if (!nsp) break;
                int ns_ad = 0, ns_bogus = 0;
                if (iterate(start_servers, n_start_servers, noglue_ns[i], fam_ok(0) ? RRTYPE_A : RRTYPE_AAAA, 0, nsp,
                           &ns_ad, &ns_bogus, depth + 1, deadline_ms) != 0) { free(nsp); continue; }
                for (int k = 0; k < nsp->n_answers && n_next < ZH_ITER_MAX_NEXT; k++) {
                    if (!addr_text(nsp->answers[k].type, nsp->answers[k].rdlen, nsp->msg + nsp->answers[k].rdata_off, next_ips[n_next], sizeof(next_ips[n_next]))) continue;
                    next_servers[n_next] = next_ips[n_next];
                    n_next++;
                    break;   /* one address is enough per NS name */
                }
                free(nsp);
            }
        }
        if (n_next == 0) {
            if (iter_debug())
                fprintf(stderr, "[ZH-ITER] FAIL %s (depth=%d): referral for '%s' had %d glue-less NS and no usable address"
                                " (depth_limit=%s, time_left=%dms)\n",
                       qname, depth, child_zone, n_noglue,
                       depth >= ZH_ITER_MAX_NS_RESOLVE_DEPTH ? "hit" : "not hit", time_left_ms(deadline_ms));
            return -1;   /* no usable server address for this delegation at all */
        }

        int kc = (want_dnssec && st.secure && !st.bogus) ? kc_get(child_zone, &st) : -1;
        if (kc == 0) st.secure = 0;                    /* cached: proven insecure delegation */
        if (kc < 0 && want_dnssec && st.secure && !st.bogus) {
            /* The referral may skip labels (e.g. the .uk servers answering
             * for www.example.co.uk refer straight to example.co.uk when
             * they also serve co.uk); collect_child_ds asks the servers we
             * just used, which serve every zone in between. */
            int rc;
            if (label_count(child_zone) == label_count(st.zone) + 1) {
                rc = collect_child_ds(&p, servers, n_servers, child_zone, &st, deadline_ms);
            } else {
                char parent[256];
                const char *d = strchr(child_zone, '.');
                snprintf(parent, sizeof(parent), "%s", d ? d + 1 : "");
                rc = descend_to(servers, n_servers, parent, &st, deadline_ms);
                if (rc == 1) rc = collect_child_ds(&p, servers, n_servers, child_zone, &st, deadline_ms);
            }
            if (rc == 1) {
                rc = fetch_and_validate_keys(next_servers, n_next, child_zone, &st, 0, deadline_ms);
                if (rc != 1) st.bogus = 1;
            } else if (rc == 0) {
                st.secure = 0;   /* PROVEN insecure delegation from here down */
                kc_put(child_zone, 0, NULL, 0, 900);
            } else {
                st.bogus = 1;
            }
            if (st.bogus) { st.secure = 0; }
        }

        if (want_dnssec && !st.secure && !st.bogus) kc_put(child_zone, 0, NULL, 0, 900);   /* below a proven-insecure cut */
        if (!st.bogus) {
            uint32_t ttl = ZH_KC_MAX_TTL;
            for (int i = 0; i < p.n_authority; i++)
                if (p.authority[i].type == RRTYPE_NS && strcasecmp(p.authority[i].name, child_zone) == 0 && p.authority[i].ttl < ttl)
                    ttl = p.authority[i].ttl;
            if (start_servers == ROOT_HINTS) dc_put(child_zone, (const char (*)[ZH_IPLEN])next_ips, n_next, ttl);
        }
        snprintf(cur_zone, sizeof(cur_zone), "%s", child_zone);
        for (int i = 0; i < n_next; i++) {
            snprintf(cur_ips[i], sizeof(cur_ips[i]), "%s", next_servers[i]);
            servers[i] = cur_ips[i];
        }
        n_servers = n_next;
    }
    return -1;
}

/* ---- public entry points --------------------------------------------------- */

/* Writes one DNS name into out[] at *pos, advancing it; compressed to a
 * pointer at offset 12 (the original question) when it matches qname
 * exactly, written uncompressed otherwise - correctness doesn't depend on
 * compression, only size does, and these are small messages. */
static int write_name(const char *name, const char *qname, uint8_t *out, size_t cap, size_t *pos) {
    if (strcasecmp(name, qname) == 0) {
        if (*pos + 2 > cap) return -1;
        out[(*pos)++] = 0xC0; out[(*pos)++] = 0x0C;
        return 0;
    }
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || *pos + 1 + llen > cap) return -1;
        /* Lowercased: names decoded from upstream replies often carry this
         * module's own 0x20 case randomization (a compression pointer back
         * into our randomized question), which clients shouldn't see. */
        out[(*pos)++] = (uint8_t)llen;
        for (size_t i = 0; i < llen; i++) out[*pos + i] = (uint8_t)tolower((unsigned char)p[i]);
        *pos += llen;
        p += llen; if (*p == '.') p++;
    }
    if (*pos + 1 > cap) return -1;
    out[(*pos)++] = 0x00;
    return 0;
}

/* Writes one full A/AAAA answer RR (name, type, IN class, ttl, rdlength,
 * rdata) at *pos. `msg` must be the parsed_t buffer this rr's offsets are
 * relative to. A/AAAA rdata is just a raw 4/16-byte address, never a name,
 * so copying it verbatim is always safe - unlike CNAME rdata, see below. */
static int write_rr(const rr_t *rr, const uint8_t *msg, const char *qname, uint8_t *out, size_t cap, size_t *pos) {
    if (write_name(rr->name, qname, out, cap, pos) != 0) return -1;
    if (*pos + 10 + rr->rdlen > cap) return -1;
    out[(*pos)++] = (uint8_t)(rr->type >> 8); out[(*pos)++] = (uint8_t)rr->type;
    out[(*pos)++] = 0x00; out[(*pos)++] = 0x01;
    out[(*pos)++] = (uint8_t)(rr->ttl >> 24); out[(*pos)++] = (uint8_t)(rr->ttl >> 16);
    out[(*pos)++] = (uint8_t)(rr->ttl >> 8);  out[(*pos)++] = (uint8_t)rr->ttl;
    out[(*pos)++] = (uint8_t)(rr->rdlen >> 8); out[(*pos)++] = (uint8_t)rr->rdlen;
    memcpy(out + *pos, msg + rr->rdata_off, rr->rdlen);
    *pos += rr->rdlen;
    return 0;
}

/* Writes one CNAME RR. Unlike A/AAAA, a CNAME's rdata is itself a DNS name,
 * and the upstream server's response may have compressed it (a pointer
 * into THAT message) - copying those bytes verbatim into our own,
 * differently-laid-out output packet would point at the wrong thing
 * there. Decode it against the source message with parse_name(), then
 * write it out fresh via write_name() (uncompressed is always safe; only
 * an owner name ever gets compressed to the question, and a CNAME target
 * is never literally the original question name). */
static int write_cname_rr(const rr_t *rr, const parsed_t *src, const char *qname, uint8_t *out, size_t cap, size_t *pos) {
    char target[256];
    if (parse_name(src->msg, src->msg_len, rr->rdata_off, target, sizeof(target)) < 0) return -1;
    if (write_name(rr->name, qname, out, cap, pos) != 0) return -1;
    if (*pos + 10 > cap) return -1;
    out[(*pos)++] = (uint8_t)(RRTYPE_CNAME >> 8); out[(*pos)++] = (uint8_t)RRTYPE_CNAME;
    out[(*pos)++] = 0x00; out[(*pos)++] = 0x01;
    out[(*pos)++] = (uint8_t)(rr->ttl >> 24); out[(*pos)++] = (uint8_t)(rr->ttl >> 16);
    out[(*pos)++] = (uint8_t)(rr->ttl >> 8);  out[(*pos)++] = (uint8_t)rr->ttl;
    size_t rdlen_pos = *pos;
    *pos += 2;   /* rdlength placeholder, filled in below once we know it */
    size_t rdata_start = *pos;
    if (write_name(target, qname, out, cap, pos) != 0) return -1;
    size_t rdlen = *pos - rdata_start;
    out[rdlen_pos] = (uint8_t)(rdlen >> 8); out[rdlen_pos + 1] = (uint8_t)rdlen;
    return 0;
}

/* Writes one answer RR of any type. Types whose rdata may legally carry
 * compressed names (RFC 3597 section 4: NS, CNAME, SOA, PTR, MX) - plus
 * SRV, which some servers compress anyway - get those names decoded
 * against the source message and written out uncompressed, since the raw
 * bytes would point into the wrong packet; every other type's rdata is
 * position-independent and copied verbatim. */
static int write_any_rr(const rr_t *rr, const parsed_t *src, const char *qname, uint8_t *out, size_t cap, size_t *pos) {
    if (rr->type == RRTYPE_CNAME) return write_cname_rr(rr, src, qname, out, cap, pos);
    int lead = -1, names = 0, tail = 0;   /* fixed bytes before the name(s), number of names, fixed bytes after */
    switch (rr->type) {
        case RRTYPE_NS: case 12 /* PTR */: lead = 0; names = 1; break;
        case 15 /* MX */:  lead = 2; names = 1; break;
        case 33 /* SRV */: lead = 6; names = 1; break;
        case 6 /* SOA */:  lead = 0; names = 2; tail = 20; break;
        default: break;
    }
    if (lead < 0) return write_rr(rr, src->msg, qname, out, cap, pos);

    if (write_name(rr->name, qname, out, cap, pos) != 0) return -1;
    if (*pos + 10 > cap) return -1;
    out[(*pos)++] = (uint8_t)(rr->type >> 8); out[(*pos)++] = (uint8_t)rr->type;
    out[(*pos)++] = 0x00; out[(*pos)++] = 0x01;
    out[(*pos)++] = (uint8_t)(rr->ttl >> 24); out[(*pos)++] = (uint8_t)(rr->ttl >> 16);
    out[(*pos)++] = (uint8_t)(rr->ttl >> 8);  out[(*pos)++] = (uint8_t)rr->ttl;
    size_t rdlen_pos = *pos; *pos += 2;
    size_t rdata_start = *pos;
    size_t off = rr->rdata_off, end = rr->rdata_off + rr->rdlen;
    if (off + (size_t)lead > end || *pos + (size_t)lead > cap) return -1;
    memcpy(out + *pos, src->msg + off, (size_t)lead); *pos += (size_t)lead; off += (size_t)lead;
    for (int k = 0; k < names; k++) {
        char nm[256];
        int next = parse_name(src->msg, src->msg_len, off, nm, sizeof(nm));
        if (next < 0 || (size_t)next > end) return -1;
        if (nm[0]) { if (write_name(nm, "\x01", out, cap, pos) != 0) return -1; }   /* never compress to qname */
        else { if (*pos + 1 > cap) return -1; out[(*pos)++] = 0x00; }
        off = (size_t)next;
    }
    if (off + (size_t)tail != end || *pos + (size_t)tail > cap) return -1;
    memcpy(out + *pos, src->msg + off, (size_t)tail); *pos += (size_t)tail;
    size_t rdlen = *pos - rdata_start;
    out[rdlen_pos] = (uint8_t)(rdlen >> 8); out[rdlen_pos + 1] = (uint8_t)rdlen;
    return 0;
}

/* Resolves qname0/qtype from `start_servers` (the root for this whole
 * resolution - real root hints in production, a fake test root for
 * zh_iterative_resolve_seeded()), following CNAMEs when the terminal
 * answer is a CNAME instead of the requested type rather than returning
 * an empty answer section for it - this module's header used to flag that
 * as a known, not-yet-implemented gap, and it's common enough in practice
 * (any CDN-fronted site) that leaving it unhandled meant a large fraction
 * of real domains simply wouldn't resolve in iterative/recursive mode.
 *
 * Each chain link is independently resolved fresh from `start_servers` (a
 * CNAME target can be anywhere in the tree, so there's no profitable
 * "closer" starting point) and kept on the heap: parsed_t is large (its
 * message buffer alone is the TCP max, 65535 bytes) and a chain can be up
 * to ZH_ITER_MAX_CNAME_CHAIN long, too much to hold as stack locals
 * alongside this module's own recursive NS-address resolution inside
 * iterate(). On success returns the chain length (>=1); *chain and
 * *qnames (parallel arrays, caller must free both, and each chain[i]) hold
 * each link's parsed response and the name that was actually queried for
 * it. *dnssec_ad is 1 only if every link validated; *dnssec_bogus is 1 if
 * any link came back bogus. Returns -1 on failure (frees everything
 * itself first) - a chain that never reaches a terminal answer within
 * ZH_ITER_MAX_CNAME_CHAIN hops is treated as a loop, not a success. */
static int resolve_chased(const char **start_servers, int n_start_servers, const char *qname0, uint16_t qtype,
                          int want_dnssec, parsed_t ***chain_out, char (**qnames_out)[256],
                          int *dnssec_ad, int *dnssec_bogus, uint64_t deadline_ms) {
    parsed_t **chain = (parsed_t **)calloc(ZH_ITER_MAX_CNAME_CHAIN, sizeof(parsed_t *));
    char (*qnames)[256] = (char (*)[256])calloc(ZH_ITER_MAX_CNAME_CHAIN, sizeof(*qnames));
    if (!chain || !qnames) { free(chain); free(qnames); return -1; }

    char cur[256]; snprintf(cur, sizeof(cur), "%s", qname0);
    *dnssec_ad = 1; *dnssec_bogus = 0;   /* AND across the chain: starts true, cleared by any unvalidated link */
    int n = 0, done = 0;
    while (n < ZH_ITER_MAX_CNAME_CHAIN) {
        parsed_t *p = (parsed_t *)malloc(sizeof(parsed_t));
        if (!p) break;
        snprintf(qnames[n], sizeof(qnames[n]), "%s", cur);
        int ad = 0, bogus = 0;
        if (iterate(start_servers, n_start_servers, cur, qtype, want_dnssec, p, &ad, &bogus, 0, deadline_ms) != 0) { free(p); break; }
        chain[n++] = p;
        if (!ad) *dnssec_ad = 0;
        if (bogus) *dnssec_bogus = 1;

        if (p->rcode != 0) { done = 1; break; }             /* NXDOMAIN etc - terminal, nothing more to chase */
        int has_qtype = 0;
        for (int i = 0; i < p->n_answers; i++)
            if (p->answers[i].type == qtype && strcasecmp(p->answers[i].name, cur) == 0) { has_qtype = 1; break; }
        if (has_qtype) { done = 1; break; }                 /* got what was asked for - terminal */

        char target[256] = "";
        for (int i = 0; i < p->n_answers; i++) {
            if (p->answers[i].type == RRTYPE_CNAME && strcasecmp(p->answers[i].name, cur) == 0 &&
                parse_name(p->msg, p->msg_len, p->answers[i].rdata_off, target, sizeof(target)) >= 0) break;
        }
        if (!target[0]) { done = 1; break; }                /* NODATA: no qtype, no CNAME either - terminal as-is */
        snprintf(cur, sizeof(cur), "%s", target);
    }
    if (!done) {
        if (iter_debug()) fprintf(stderr, "[ZH-ITER] FAIL %s: CNAME chase gave up after %d/%d link(s), stuck on '%s'"
                                  " (see the iterate() FAIL line just above this one for why that link failed)\n",
                                  qname0, n, ZH_ITER_MAX_CNAME_CHAIN, cur);
        for (int i = 0; i < n; i++) free(chain[i]);
        free(chain); free(qnames);
        return -1;
    }
    *chain_out = chain;
    *qnames_out = qnames;
    return n;
}

static int resolve_with_servers(const char **start_servers, int n_start_servers,
                                const uint8_t *q, size_t qlen, int want_dnssec,
                                uint8_t *out, size_t cap, int *dnssec_ad, int *dnssec_bogus) {
    *dnssec_ad = 0; *dnssec_bogus = 0;
    if (qlen < 12) return -1;
    uint16_t client_id = (uint16_t)((q[0] << 8) | q[1]);
    uint16_t qdc = (uint16_t)((q[4] << 8) | q[5]);
    if (qdc != 1) return -1;

    char qname[256];
    int qend = parse_name(q, qlen, 12, qname, sizeof(qname));
    if (qend < 0 || (size_t)qend + 4 > qlen) return -1;
    uint16_t qtype = (uint16_t)((q[qend] << 8) | q[qend + 1]);

    /* Every ordinary data type is resolved and validated the same way; the
     * reply writer below re-serializes names inside rdata for the types
     * that may carry compressed names. Meta/zone-transfer types aren't
     * resolvable iteratively at all (and the forwarder fallback for them is
     * zh_dns.c's call, not this module's). Before this, only A/AAAA were
     * handled and everything else - HTTPS (65) from every browser, MX,
     * TXT, PTR, SRV... - silently went to the configured forwarder. */
    if (qtype == 0 || qtype == RRTYPE_OPT || (qtype >= 128 && qtype <= 255)) return -1;

    /* A validating resolution needs the extra DS/DNSKEY round trips on a
     * cold cache; the validated-zone cache above makes warm ones cheap. */
    uint64_t deadline_ms = zh_now_ms() + (want_dnssec ? ZH_ITER_BUDGET_DNSSEC_MS : ZH_ITER_BUDGET_MS);
    if (zh_job_deadline_ms && deadline_ms > zh_job_deadline_ms) deadline_ms = zh_job_deadline_ms;  /* queued a while: don't outlive the client's wait */
    parsed_t **chain; char (*qnames)[256];
    int n = resolve_chased(start_servers, n_start_servers, qname, qtype, want_dnssec,
                           &chain, &qnames, dnssec_ad, dnssec_bogus, deadline_ms);
    if (n < 0) return -1;
    const parsed_t *terminal = chain[n - 1];

    /* Build the reply: client's original ID + question, then every CNAME
     * link in the chain followed by the terminal link's matching A/AAAA
     * records (or none, for NXDOMAIN/NODATA - the rcode carries that). */
    size_t pos = 0;
    if (cap < 12) goto fail;
    out[pos++] = (uint8_t)(client_id >> 8); out[pos++] = (uint8_t)client_id;
    /* QR, the client's own RD echoed back (RFC 1035 4.1.1), RA (we are a
     * recursive service), rcode. AD is added by the caller if earned. */
    uint16_t flags = 0x8000 /* QR=1 */ | (uint16_t)(q[2] & 0x01) << 8 /* RD */ | 0x0080 /* RA */ |
                     (uint16_t)(terminal->rcode & 0xF);
    out[pos++] = (uint8_t)(flags >> 8); out[pos++] = (uint8_t)flags;
    out[pos++] = 0x00; out[pos++] = 0x01;                      /* QDCOUNT=1 */
    size_t ancount_pos = pos;
    out[pos++] = 0x00; out[pos++] = 0x00;                      /* ANCOUNT, filled below */
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;

    /* question section, verbatim from the client's query */
    size_t qsec_len = (size_t)qend + 4 - 12;
    if (pos + qsec_len > cap) goto fail;
    memcpy(out + pos, q + 12, qsec_len); pos += qsec_len;

    int n_written = 0;
    for (int i = 0; i < n - 1; i++) {
        for (int j = 0; j < chain[i]->n_answers; j++) {
            const rr_t *rr = &chain[i]->answers[j];
            if (rr->type != RRTYPE_CNAME || strcasecmp(rr->name, qnames[i]) != 0) continue;
            if (write_cname_rr(rr, chain[i], qname, out, cap, &pos) != 0) goto fail;
            n_written++;
            break;   /* exactly one CNAME carries this link to the next */
        }
    }
    for (int j = 0; j < terminal->n_answers; j++) {
        const rr_t *rr = &terminal->answers[j];
        if (rr->type != qtype) continue;   /* the terminal link may still carry e.g. a stray CNAME; skip it */
        if (strcasecmp(rr->name, qnames[n - 1]) != 0) continue;   /* only the RRset actually asked for */
        if (write_any_rr(rr, terminal, qname, out, cap, &pos) != 0) goto fail;
        n_written++;
    }
    out[ancount_pos] = (uint8_t)(n_written >> 8);
    out[ancount_pos + 1] = (uint8_t)n_written;

    for (int i = 0; i < n; i++) free(chain[i]);
    free(chain); free(qnames);
    return (int)pos;

fail:
    for (int i = 0; i < n; i++) free(chain[i]);
    free(chain); free(qnames);
    return -1;
}

int zh_iterative_resolve_seeded(const char **start_servers, int n_start_servers,
                                const uint8_t *q, size_t qlen, uint8_t *out, size_t cap) {
    int ad, bogus;
    return resolve_with_servers(start_servers, n_start_servers, q, qlen, 0, out, cap, &ad, &bogus);
}

int zh_iterative_resolve(const uint8_t *q, size_t qlen, uint8_t *out, size_t cap) {
    int ad, bogus;
    return resolve_with_servers(ROOT_HINTS, (int)ROOT_HINT_COUNT, q, qlen, 0, out, cap, &ad, &bogus);
}

int zh_iterative_resolve_dnssec(const uint8_t *q, size_t qlen, uint8_t *out, size_t cap,
                                int *dnssec_ad, int *dnssec_bogus) {
    return resolve_with_servers(ROOT_HINTS, (int)ROOT_HINT_COUNT, q, qlen, 1, out, cap, dnssec_ad, dnssec_bogus);
}
