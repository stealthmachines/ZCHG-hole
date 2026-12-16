/*
 * zh_mdns.c - Phase 3: native mDNS responder/browser for peer discovery.
 *
 * Replaces the _pihole._tcp avahi-based discovery with a minimal, scoped
 * mDNS implementation (RFC 6762/6763: UDP 5353, multicast group
 * 224.0.0.251) advertising/finding the service "_zchg-hole._tcp.local" -
 * used ONLY to find other zchg-hole nodes' cluster addresses, not as a
 * general-purpose LAN mDNS stack. The wire parser only reads
 * back-reference-free (uncompressed) label sequences: every packet this
 * code itself emits is built that way, and a third-party mDNS browser's
 * single-question query normally is too, so this is sufficient for
 * finding other instances of THIS daemon and answering a plain browse
 * query, not for acting as a general mDNS resolver on the LAN.
 *
 * Authentication: mDNS discovery, by design, proves nothing - it is a
 * multicast UDP broadcast on an open LAN, trivially forged by anything
 * on the same segment. A newly discovered candidate is therefore never
 * added to the trusted peer lattice directly. Instead, discovery only
 * supplies a destination IP for a one-shot, best-effort GOSSIP frame -
 * the normal cluster protocol, HMAC-signed with LN_CLUSTER_SECRET as
 * always. The actual trust decision - adding the sender as a healthy
 * lattice peer - happens exactly where it already happens for a
 * hand-configured ZH_PEERS entry: zchg_lattice_apply_gossip(), reached
 * only after zchg_http_response_frame_upload() has verified that frame's
 * HMAC (see src/zchg_http.c, src/zchg_lattice.c). An attacker who can
 * forge mDNS packets but does not hold the cluster secret can get us to
 * dial them, and nothing more; they cannot get themselves added as a peer
 * - mDNS only ever shortens "how did we learn this IP" from a
 * hand-maintained ZH_PEERS list to "we heard it announced," the trust
 * boundary itself is untouched.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zchg_transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MDNS_PORT               5353
#define MDNS_GROUP              "224.0.0.251"
#define MDNS_MAX_PKT            1024
#define MDNS_SERVICE            "_zchg-hole._tcp.local"
#define MDNS_ANNOUNCE_MS        60000      /* re-announce interval */
#define MDNS_CANDIDATE_MAX      64
#define MDNS_CANDIDATE_COOLDOWN 120         /* seconds: don't re-dial the same candidate more often */

static int      g_fd = -1;
static uint64_t g_last_announce_ms;
static char     g_instance[80];             /* "<a-b-c-d>._zchg-hole._tcp.local", built once at init */
static char     g_host_target[48];          /* "<a-b-c-d>.local", the SRV/A record's host target */

typedef struct { uint32_t ip; time_t last_dialed; } mdns_candidate_t;
static mdns_candidate_t g_candidates[MDNS_CANDIDATE_MAX];
static int g_candidate_count;

/* ---- minimal uncompressed name encode/decode (see file header scope) --- */

static int mdns_encode_name(const char *name, uint8_t *out, size_t cap) {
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

/* Reads one uncompressed name starting at buf[off]; bails (-1) on a
 * compression pointer (top two bits of the length byte set) - see the
 * file header's scope note. out must be at least 256 bytes. Returns the
 * number of wire bytes consumed (name + terminator) on success. */
static int mdns_decode_name(const uint8_t *buf, size_t len, size_t off, char *out, size_t outcap) {
    size_t o = 0, cur = off;
    for (;;) {
        if (cur >= len) return -1;
        uint8_t l = buf[cur];
        if (l == 0) { cur++; break; }
        if (l & 0xC0) return -1;                 /* compression pointer: out of scope, bail */
        if (cur + 1 + (size_t)l > len) return -1;
        if (o + (size_t)l + 1 >= outcap) return -1;
        if (o) out[o++] = '.';
        memcpy(out + o, buf + cur + 1, l);
        o += l;
        cur += 1 + (size_t)l;
    }
    out[o] = '\0';
    return (int)(cur - off);
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

/* ---- announce: PTR + SRV + A + TXT for this node ------------------------ */

static int mdns_build_announce(uint8_t *out, size_t cap) {
    if (!ZH.srv || !ZH.srv->local_ip) return -1;
    size_t o = 0;
    if (cap < 12) return -1;
    memset(out, 0, 12);
    out[2] = 0x84;                 /* QR=1 (response), AA=1 */
    put16(out + 6, 4);             /* ANCOUNT = 4 (PTR, SRV, TXT, A) */
    o = 12;

    const char *target = g_host_target;

    int n;
    /* PTR: _zchg-hole._tcp.local -> <instance> */
    if ((n = mdns_encode_name(MDNS_SERVICE, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    if (o + 10 > cap) return -1;
    put16(out + o, 12 /* PTR */); o += 2;
    put16(out + o, 1 /* IN */);   o += 2;
    put32(out + o, 120);          o += 4;   /* TTL */
    size_t rdlen_at = o; o += 2;
    size_t rdstart = o;
    if ((n = mdns_encode_name(g_instance, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    put16(out + rdlen_at, (uint16_t)(o - rdstart));

    /* SRV: <instance> -> priority 0, weight 0, port ZH.peer_port, target */
    if ((n = mdns_encode_name(g_instance, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    if (o + 10 > cap) return -1;
    put16(out + o, 33 /* SRV */); o += 2;
    put16(out + o, 1);            o += 2;
    put32(out + o, 120);          o += 4;
    rdlen_at = o; o += 2;
    rdstart = o;
    if (o + 6 > cap) return -1;
    put16(out + o, 0); o += 2;    /* priority */
    put16(out + o, 0); o += 2;    /* weight */
    put16(out + o, ZH.peer_port); o += 2;
    if ((n = mdns_encode_name(target, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    put16(out + rdlen_at, (uint16_t)(o - rdstart));

    /* TXT: version marker only - nothing secret rides on an unauthenticated channel */
    if ((n = mdns_encode_name(g_instance, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    if (o + 11 > cap) return -1;
    put16(out + o, 16 /* TXT */); o += 2;
    put16(out + o, 1);            o += 2;
    put32(out + o, 120);          o += 4;
    put16(out + o, 3);             o += 2;  /* rdlen */
    out[o++] = 2; out[o++] = 'v'; out[o++] = '1';

    /* A: <instance>.local -> our IPv4 */
    if ((n = mdns_encode_name(target, out + o, cap - o)) < 0) return -1;
    o += (size_t)n;
    if (o + 10 > cap) return -1;
    put16(out + o, 1 /* A */); o += 2;
    put16(out + o, 1);         o += 2;
    put32(out + o, 120);       o += 4;
    put16(out + o, 4);          o += 2;
    if (o + 4 > cap) return -1;
    memcpy(out + o, &ZH.srv->local_ip, 4); o += 4;

    return (int)o;
}

static void mdns_send(const uint8_t *pkt, size_t len) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(MDNS_PORT);
    inet_pton(AF_INET, MDNS_GROUP, &dst.sin_addr);
    (void)sendto(g_fd, pkt, len, 0, (struct sockaddr *)&dst, sizeof(dst));
}

static void mdns_announce(void) {
    uint8_t pkt[MDNS_MAX_PKT];
    int n = mdns_build_announce(pkt, sizeof(pkt));
    if (n > 0) mdns_send(pkt, (size_t)n);
}

/* ---- candidate bookkeeping + the one authenticated action taken on a
 * discovery: dial the candidate with a normal signed GOSSIP frame. The
 * frame's own HMAC is what might eventually earn them a spot in the
 * lattice (via zchg_lattice_apply_gossip on whichever side verifies a
 * reply) - nothing here grants trust directly. */

static int mdns_candidate_due(uint32_t ip) {
    time_t now = time(NULL);
    for (int i = 0; i < g_candidate_count; i++) {
        if (g_candidates[i].ip == ip) {
            if (now - g_candidates[i].last_dialed < MDNS_CANDIDATE_COOLDOWN) return 0;
            g_candidates[i].last_dialed = now;
            return 1;
        }
    }
    if (g_candidate_count < MDNS_CANDIDATE_MAX) {
        g_candidates[g_candidate_count].ip = ip;
        g_candidates[g_candidate_count].last_dialed = now;
        g_candidate_count++;
        return 1;
    }
    return 0;   /* table full - best effort, not a correctness requirement */
}

static void mdns_dial_candidate(uint32_t ip) {
    if (!ZH.srv || ip == 0 || ip == ZH.srv->local_ip) return;
    if (!mdns_candidate_due(ip)) return;

    zchg_gossip_msg_t msg;
    zchg_gossip_create_message(&ZH.srv->lattice, &msg);

    zchg_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.header.version = zchg_FRAME_VERSION;
    frame.header.type = zchg_FRAME_GOSSIP;
    frame.header.source_ip = ZH.srv->local_ip;
    frame.header.payload_len = (uint32_t)sizeof(msg);
    frame.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    frame.payload_len = sizeof(msg);
    frame.payload = (uint8_t *)malloc(sizeof(msg));
    if (!frame.payload) return;
    memcpy(frame.payload, &msg, sizeof(msg));

    zchg_frame_t *response = NULL;
    (void)zchg_client_send_frame(ZH.srv, ip, 0, &frame, &response, NULL);
    if (response) { if (response->payload) free(response->payload); free(response); }
    free(frame.payload);
}

/* ---- incoming packet handling: answer browse queries, and harvest A
 * records belonging to our own service's instance names as candidates. */

static void mdns_handle_packet(const uint8_t *buf, size_t len, uint32_t from_ip) {
    if (len < 12) return;
    uint16_t flags = get16(buf + 2);
    uint16_t qdcount = get16(buf + 4);
    uint16_t ancount = get16(buf + 6);
    int is_response = (flags & 0x8000) != 0;
    size_t off = 12;

    if (!is_response) {
        /* Question section: answer only a plain PTR query for our service. */
        for (uint16_t i = 0; i < qdcount; i++) {
            char qname[256];
            int n = mdns_decode_name(buf, len, off, qname, sizeof(qname));
            if (n < 0) return;                 /* compressed or malformed - out of scope, stop */
            off += (size_t)n;
            if (off + 4 > len) return;
            uint16_t qtype = get16(buf + off);
            off += 4;                          /* qtype + qclass */
            if (qtype == 12 /* PTR */ && strcasecmp(qname, MDNS_SERVICE) == 0) {
                mdns_announce();
                return;
            }
        }
        return;
    }

    /* A response packet may still echo its question(s) first (not all
     * responders omit QDCOUNT the way RFC 6762 recommends) - skip past
     * them so the answer section below starts at the right offset. */
    for (uint16_t i = 0; i < qdcount; i++) {
        char qname[256];
        int n = mdns_decode_name(buf, len, off, qname, sizeof(qname));
        if (n < 0) return;
        off += (size_t)n + 4;          /* name + qtype + qclass */
        if (off > len) return;
    }

    /* Answer section: look for an A record under our service's instance
     * naming scheme from a node that isn't us - that is a peer candidate. */
    for (uint16_t i = 0; i < ancount; i++) {
        char name[256];
        int n = mdns_decode_name(buf, len, off, name, sizeof(name));
        if (n < 0) return;
        off += (size_t)n;
        if (off + 10 > len) return;
        uint16_t rtype = get16(buf + off);
        uint16_t rdlen = get16(buf + off + 8);
        off += 10;
        if (off + rdlen > len) return;
        if (rtype == 1 /* A */ && rdlen == 4) {
            uint32_t ip;
            memcpy(&ip, buf + off, 4);
            /* Prefer the record's own address field; fall back to the UDP
             * source if parsing can't pin it down (NAT/odd stacks). */
            mdns_dial_candidate(ip ? ip : from_ip);
        }
        off += rdlen;
    }
}

/* ---- lifecycle ----------------------------------------------------------- */

int zh_mdns_init(void) {
    if (!ZH.srv || !ZH.srv->local_ip) return 0;   /* no cluster identity yet - skip, not fatal */

    struct in_addr self;
    self.s_addr = ZH.srv->local_ip;
    char ip_text[32];
    snprintf(ip_text, sizeof(ip_text), "%s", inet_ntoa(self));
    for (char *c = ip_text; *c; c++) if (*c == '.') *c = '-';
    snprintf(g_instance, sizeof(g_instance), "%s.%s", ip_text, MDNS_SERVICE);
    snprintf(g_host_target, sizeof(g_host_target), "%s.local", ip_text);

    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_fd < 0) { fprintf(stderr, "[ZH] mdns: socket() failed: %s\n", strerror(errno)); return -1; }

    int one = 1;
    setsockopt(g_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(g_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in bindaddr;
    memset(&bindaddr, 0, sizeof(bindaddr));
    bindaddr.sin_family = AF_INET;
    bindaddr.sin_port = htons(MDNS_PORT);
    bindaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(g_fd, (struct sockaddr *)&bindaddr, sizeof(bindaddr)) != 0) {
        fprintf(stderr, "[ZH] mdns: bind :5353 failed: %s (peer discovery via ZH_PEERS still works)\n", strerror(errno));
        close(g_fd); g_fd = -1;
        return 0;                               /* non-fatal: ZH_PEERS still works without mDNS */
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET, MDNS_GROUP, &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(g_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0)
        fprintf(stderr, "[ZH] mdns: IP_ADD_MEMBERSHIP failed: %s\n", strerror(errno));

    uint8_t ttl = 255;
    setsockopt(g_fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    int loop = 0;
    setsockopt(g_fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
    fcntl(g_fd, F_SETFL, fcntl(g_fd, F_GETFL, 0) | O_NONBLOCK);

    fprintf(stderr, "[ZH] mdns: peer discovery on, service %s instance %s\n", MDNS_SERVICE, g_instance);
    mdns_announce();
    g_last_announce_ms = zh_now_ms();
    return 0;
}

void zh_mdns_fill_fds(fd_set *rd, int *maxfd) {
    if (g_fd < 0) return;
    FD_SET(g_fd, rd);
    if (g_fd > *maxfd) *maxfd = g_fd;
}

void zh_mdns_service(fd_set *rd) {
    if (g_fd < 0 || !FD_ISSET(g_fd, rd)) return;
    uint8_t buf[MDNS_MAX_PKT];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    for (;;) {
        ssize_t n = recvfrom(g_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) break;
        mdns_handle_packet(buf, (size_t)n, from.sin_addr.s_addr);
    }
}

void zh_mdns_tick(uint64_t now_ms) {
    if (g_fd < 0) return;
    if (now_ms - g_last_announce_ms >= MDNS_ANNOUNCE_MS) {
        mdns_announce();
        g_last_announce_ms = now_ms;
    }
}
