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

#define ZH_ITER_MAX_HOPS        20
#define ZH_ITER_SERVERS_PER_HOP 3     /* how many candidate servers to try per hop before failing it */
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
};
#define ROOT_HINT_COUNT (sizeof(ROOT_HINTS) / sizeof(ROOT_HINTS[0]))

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
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);

    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(53);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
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
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(53);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

    uint16_t sent_id; char sent_qname[256]; uint8_t qbuf[320 + 16];
    size_t qlen = build_query(qname, qtype, want_dnssec, &sent_id, sent_qname, sizeof(sent_qname), qbuf, sizeof(qbuf));
    if (qlen == 0) { close(fd); return -1; }

    if (sendto(fd, qbuf, qlen, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)qlen) { close(fd); return -1; }

    uint8_t buf[ZH_ITER_UDP_MSGBUF];
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    if (n < 12) return -1;

    if (parse_message(buf, (size_t)n, sent_id, sent_qname, out) != 0) return -1;
    if (out->tc) return query_tcp(ip, qname, qtype, want_dnssec, out, deadline_ms);
    return 0;
}

/* ---- DNSSEC chain-of-trust state, threaded through the hop loop ---------- */
typedef struct {
    int enabled;         /* ZH_DNSSEC=1 */
    int secure;          /* chain down to the CURRENT zone is proven intact */
    int bogus;           /* explicit validation failure seen somewhere in the chain */
    zh_rr_t keys[ZH_DNSSEC_MAX_KEYS]; int n_keys;   /* validated keyset of the current zone */
    zh_rr_t ds[ZH_DNSSEC_MAX_DS];     int n_ds;     /* pending DS for the next (child) zone, if any */
} dnssec_state_t;

static void rr_from(const parsed_t *p, const rr_t *r, zh_rr_t *out) {
    memcpy(out->name, r->name, sizeof(out->name));
    out->type = r->type; out->class = r->class; out->ttl = r->ttl;
    out->rdata = p->msg + r->rdata_off; out->rdlen = r->rdlen;
}

/* Fetch zonename's DNSKEY RRset from one of servers[] and check it against
 * whichever secure entry point applies (the built-in root anchor if
 * zonename is the root, otherwise st->ds collected at the referral into
 * this zone). On success, st->keys/n_keys holds the validated keyset and
 * this returns 1. Returns 0 (chain goes insecure here, not a failure) or
 * -1 (bogus: material was present but did not check out) otherwise. */
static int fetch_and_validate_keys(const char **servers, int n_servers, const char *zonename,
                                   dnssec_state_t *st, int is_root, uint64_t deadline_ms) {
    parsed_t p;
    int ok = 0;
    for (int i = 0; i < n_servers && i < ZH_ITER_SERVERS_PER_HOP; i++)
        if (query_one(servers[i], zonename, RRTYPE_DNSKEY, 1, &p, deadline_ms) == 0) { ok = 1; break; }
    if (!ok || p.rcode != 0 || p.n_answers == 0) return 0;   /* no DNSKEY - zone not signed (or unreachable): insecure */

    zh_rr_t keyset[ZH_DNSSEC_MAX_KEYS]; int nk = 0;
    zh_rr_t rrsig; int have_sig = 0;
    for (int i = 0; i < p.n_answers && nk < ZH_DNSSEC_MAX_KEYS; i++) {
        if (p.answers[i].type == RRTYPE_DNSKEY) rr_from(&p, &p.answers[i], &keyset[nk++]);
        else if (p.answers[i].type == RRTYPE_RRSIG && !have_sig) {
            if (p.answers[i].rdlen >= 2 && (uint16_t)((p.msg[p.answers[i].rdata_off] << 8) |
                p.msg[p.answers[i].rdata_off + 1]) == RRTYPE_DNSKEY) {
                rr_from(&p, &p.answers[i], &rrsig); have_sig = 1;
            }
        }
    }
    if (nk == 0 || !have_sig) return 0;

    if (!zh_dnssec_verify_rrset(&rrsig, keyset, nk, keyset, nk)) return -1;   /* signed but doesn't check out: bogus */

    int anchored = 0;
    for (int i = 0; i < nk && !anchored; i++) {
        if (is_root) anchored = zh_dnssec_is_trust_anchor(&keyset[i]);
        else anchored = st->n_ds > 0 && zh_dnssec_ds_matches_key(&keyset[i], st->ds, st->n_ds) >= 0;
    }
    if (!anchored) return is_root ? -1 : -1;   /* DNSKEY RRset is self-consistent but not tied to the parent's DS/anchor: bogus */

    memcpy(st->keys, keyset, sizeof(keyset));
    st->n_keys = nk;
    return 1;
}

/* Look for a validated DS RRset for child_zone among the records already
 * in this referral response (the common case - a signed parent includes
 * DS inline alongside the NS records); verify it against the parent's
 * (already-validated) keyset. Falls back to an explicit DS query at the
 * parent only when nothing usable was inline. */
static int collect_child_ds(const parsed_t *p, const char **parent_servers, int n_parent_servers,
                            const char *child_zone, dnssec_state_t *st, uint64_t deadline_ms) {
    zh_rr_t ds_set[ZH_DNSSEC_MAX_DS]; int nds = 0;
    zh_rr_t rrsig; int have_sig = 0;
    for (int i = 0; i < p->n_authority && nds < ZH_DNSSEC_MAX_DS; i++) {
        if (p->authority[i].type == RRTYPE_DS && strcasecmp(p->authority[i].name, child_zone) == 0) {
            rr_from(p, &p->authority[i], &ds_set[nds++]);
        } else if (p->authority[i].type == RRTYPE_RRSIG && !have_sig &&
                  strcasecmp(p->authority[i].name, child_zone) == 0) {
            if (p->authority[i].rdlen >= 2 && (uint16_t)((p->msg[p->authority[i].rdata_off] << 8) |
                p->msg[p->authority[i].rdata_off + 1]) == RRTYPE_DS) {
                rr_from(p, &p->authority[i], &rrsig); have_sig = 1;
            }
        }
    }
    parsed_t dq;
    if (nds == 0) {
        int ok = 0;
        for (int i = 0; i < n_parent_servers && i < ZH_ITER_SERVERS_PER_HOP; i++)
            if (query_one(parent_servers[i], child_zone, RRTYPE_DS, 1, &dq, deadline_ms) == 0) { ok = 1; break; }
        if (!ok) return 0;
        if (dq.n_answers == 0) {
            /* Denial of DS is a legitimate "this delegation goes insecure"
             * proof when backed by a verified NSEC/NSEC3 over the parent's
             * own authority section; absent that proof, don't claim it -
             * just stop being secure from here down (no bogus, no crash). */
            zh_rr_t auth[ZH_DNSSEC_MAX_RRS]; int na = 0;
            for (int i = 0; i < dq.n_authority && na < ZH_DNSSEC_MAX_RRS; i++) rr_from(&dq, &dq.authority[i], &auth[na++]);
            (void)zh_dnssec_denial_proven(child_zone, RRTYPE_DS, auth, na, st->keys, st->n_keys);
            return 0;
        }
        have_sig = 0; nds = 0;
        for (int i = 0; i < dq.n_answers && nds < ZH_DNSSEC_MAX_DS; i++) {
            if (dq.answers[i].type == RRTYPE_DS) rr_from(&dq, &dq.answers[i], &ds_set[nds++]);
            else if (dq.answers[i].type == RRTYPE_RRSIG && !have_sig) { rr_from(&dq, &dq.answers[i], &rrsig); have_sig = 1; }
        }
    }
    if (nds == 0 || !have_sig) return 0;
    if (!zh_dnssec_verify_rrset(&rrsig, ds_set, nds, st->keys, st->n_keys)) { st->bogus = 1; return 0; }

    memcpy(st->ds, ds_set, sizeof(ds_set));
    st->n_ds = nds;
    return 1;
}

/* Resolve one name/qtype iteratively. On success fills *result with the
 * final parsed response and returns 0; *dnssec_ad is set when the answer
 * (or NXDOMAIN/NODATA) was cryptographically validated end to end, and
 * *dnssec_bogus when DNSSEC material was present but failed to validate
 * (distinct from a zone simply being unsigned). Returns -1 if resolution
 * could not complete at all.
 *
 * `depth` guards the one place this function calls itself: resolving the
 * address of an NS name that a referral gave with no glue (see below). It
 * is 0 for every top-level call (the public entry points and the CNAME
 * chaser both start here) and is irrelevant otherwise.
 *
 * `deadline_ms` is this whole top-level resolution's overall wall-clock
 * ceiling (a zh_now_ms() value, shared across every hop, every nested
 * glue-less-NS lookup, and - via resolve_chased() - every CNAME link);
 * once it passes, every further query attempt bails immediately rather
 * than spending its full per-attempt timeout, so a resolution that can't
 * complete in time fails fast instead of slowly. */
static int iterate(const char **start_servers, int n_start_servers, const char *qname,
                   uint16_t qtype, int want_dnssec, parsed_t *result, int *dnssec_ad, int *dnssec_bogus,
                   int depth, uint64_t deadline_ms) {
    const char *servers[ZH_ITER_MAX_NEXT];
    int n_servers = n_start_servers < ZH_ITER_MAX_NEXT ? n_start_servers : ZH_ITER_MAX_NEXT;
    for (int i = 0; i < n_servers; i++) servers[i] = start_servers[i];

    char next_ips[ZH_ITER_MAX_NEXT][16];
    const char *next_servers[ZH_ITER_MAX_NEXT];

    dnssec_state_t st; memset(&st, 0, sizeof(st));
    st.enabled = want_dnssec;
    if (want_dnssec) {
        int rc = fetch_and_validate_keys(servers, n_servers, ".", &st, 1, deadline_ms);
        st.secure = rc == 1;
        if (rc < 0) st.bogus = 1;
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
        if (!ok) {
            if (iter_debug()) fprintf(stderr, "[ZH-ITER] FAIL %s (depth=%d): no answer from %d candidate(s) at hop %d, %dms left\n",
                                      qname, depth, tried, hop, time_left_ms(deadline_ms));
            return -1;
        }

        if (p.n_answers > 0 || p.rcode != 0 || p.n_authority == 0) {
            *result = p;
            if (want_dnssec && st.secure) {
                if (p.n_answers > 0) {
                    zh_rr_t set[ZH_DNSSEC_MAX_RRS]; int ns = 0;
                    zh_rr_t rrsig; int have_sig = 0;
                    for (int i = 0; i < p.n_answers && ns < ZH_DNSSEC_MAX_RRS; i++) {
                        if (p.answers[i].type == qtype) rr_from(&p, &p.answers[i], &set[ns++]);
                        else if (p.answers[i].type == RRTYPE_RRSIG && !have_sig) {
                            if (p.answers[i].rdlen >= 2 && (uint16_t)((p.msg[p.answers[i].rdata_off] << 8) |
                                p.msg[p.answers[i].rdata_off + 1]) == qtype) { rr_from(&p, &p.answers[i], &rrsig); have_sig = 1; }
                        }
                    }
                    if (ns > 0 && have_sig && zh_dnssec_verify_rrset(&rrsig, set, ns, st.keys, st.n_keys)) *dnssec_ad = 1;
                    else if (ns > 0) st.bogus = 1;   /* answer present in a secure zone but didn't validate */
                } else {
                    zh_rr_t auth[ZH_DNSSEC_MAX_RRS]; int na = 0;
                    for (int i = 0; i < p.n_authority && na < ZH_DNSSEC_MAX_RRS; i++) rr_from(&p, &p.authority[i], &auth[na++]);
                    if (zh_dnssec_denial_proven(qname, qtype, auth, na, st.keys, st.n_keys)) *dnssec_ad = 1;
                }
            }
            *dnssec_bogus = st.bogus;
            return 0;   /* terminal: success, NXDOMAIN, or other final rcode */
        }

        int n_next = 0;
        char child_zone[256] = "";
        char noglue_ns[ZH_ITER_MAX_NEXT][256]; int n_noglue = 0;
        for (int i = 0; i < p.n_authority && n_next < ZH_ITER_MAX_NEXT; i++) {
            if (p.authority[i].type != RRTYPE_NS) continue;  /* only NS records drive referrals */
            if (!child_zone[0]) snprintf(child_zone, sizeof(child_zone), "%s", p.authority[i].name);
            char ns_name[256];
            if (parse_name(p.msg, p.msg_len, p.authority[i].rdata_off, ns_name, sizeof(ns_name)) < 0) continue;
            int found = 0;
            for (int j = 0; j < p.n_additional; j++) {
                if (strcasecmp(p.additional[j].name, ns_name) == 0 && p.additional[j].type == RRTYPE_A &&
                    p.additional[j].rdlen == 4) {
                    const uint8_t *r = p.msg + p.additional[j].rdata_off;
                    snprintf(next_ips[n_next], sizeof(next_ips[n_next]), "%u.%u.%u.%u", r[0], r[1], r[2], r[3]);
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
                parsed_t nsp; int ns_ad = 0, ns_bogus = 0;
                if (iterate(start_servers, n_start_servers, noglue_ns[i], RRTYPE_A, 0, &nsp,
                           &ns_ad, &ns_bogus, depth + 1, deadline_ms) != 0) continue;
                for (int k = 0; k < nsp.n_answers && n_next < ZH_ITER_MAX_NEXT; k++) {
                    if (nsp.answers[k].type != RRTYPE_A || nsp.answers[k].rdlen != 4) continue;
                    const uint8_t *r = nsp.msg + nsp.answers[k].rdata_off;
                    snprintf(next_ips[n_next], sizeof(next_ips[n_next]), "%u.%u.%u.%u", r[0], r[1], r[2], r[3]);
                    next_servers[n_next] = next_ips[n_next];
                    n_next++;
                    break;   /* one address is enough per NS name */
                }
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

        if (want_dnssec && st.secure && child_zone[0]) {
            st.n_ds = 0;
            int got_ds = collect_child_ds(&p, servers, n_servers, child_zone, &st, deadline_ms);
            if (got_ds) {
                int rc = fetch_and_validate_keys(next_servers, n_next, child_zone, &st, 0, deadline_ms);
                if (rc < 0) st.bogus = 1;
                st.secure = rc == 1;
            } else {
                st.secure = 0;   /* proven-or-assumed insecure delegation from here down */
            }
        }

        for (int i = 0; i < n_next; i++) servers[i] = next_servers[i];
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
        out[(*pos)++] = (uint8_t)llen; memcpy(out + *pos, p, llen); *pos += llen;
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
        for (int i = 0; i < p->n_answers; i++) if (p->answers[i].type == qtype) { has_qtype = 1; break; }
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

    /* This phase handles A and AAAA directly; other qtypes aren't yet
     * synthesized into a safe reply - see header. */
    if (qtype != RRTYPE_A && qtype != RRTYPE_AAAA) return -1;

    uint64_t deadline_ms = zh_now_ms() + ZH_ITER_BUDGET_MS;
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
    uint16_t flags = 0x8000 /* QR=1 */ | (uint16_t)(terminal->rcode & 0xF);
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
        if (write_rr(rr, terminal->msg, qname, out, cap, &pos) != 0) goto fail;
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
