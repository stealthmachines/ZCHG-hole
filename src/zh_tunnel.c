/*
 * zh_tunnel.c - Phase 6(a): socket/chunking integration. Carries real TCP
 * traffic to/from a "public host" cluster peer in fixed 256-byte Tafel
 * wire frames (hdgl_wire.h: projective hint, Trunc64 tag keyed by s||a||b,
 * FIRE per frame, AIR epoch ratchet, WATER sweep), up to ZH_TUNNEL_BATCH of
 * them per request, riding the existing authenticated
 * zchg_frame HTTP front door as a new frame type (zchg_FRAME_TUNNEL) -
 * no separate listener/port for the cluster side, no new crypto: every
 * tunnel frame is HMAC-signed with LN_CLUSTER_SECRET exactly like
 * GOSSIP/HEALTH/FILESWAP already are.
 *
 * Roles (symmetric code, different env vars):
 *   - "home": ZH_TUNNEL_LISTEN accepts local connections (e.g. a browser
 *     pointed at a local port) and tunnels each one to ZH_TUNNEL_PEER,
 *     asking it to dial ZH_TUNNEL_DEST on its own end - a port-forward
 *     through the cluster, replacing the old Tor hop.
 *   - "public host": needs no tunnel-specific config beyond ZH_TUNNEL=1;
 *     it only ever reacts to an inbound OPEN frame by dialing out.
 * A node can be both at once (different peers, different streams).
 *
 * Wire format (frame payload, after the ordinary zchg_frame_header_t):
 *   tun_hdr_t { stream_id, op, arg } followed by op-specific bytes - see
 *   tun_hdr_t below. Streams are keyed by (peer_ip, stream_id): stream_id
 *   is only unique per peer, so every lookup also matches the frame's
 *   already-HMAC-verified header.source_ip.
 *
 * Desync recovery: every DATA request names the index of its first frame.
 * A gap triggers one RESYNC_REQ; the sender answers from its ring of recently
 * sealed frames (RESYNC_DATA, handled exactly like DATA). A frame that does
 * not authenticate at the expected state is looked for within the WATER
 * sweep (hdgl_wire_open), and asked for again if it is not found.
 *
 * Confidentiality note: like the rest of the ZCHG peer channel, this is
 * HMAC-authenticated, not encrypted: the Tafel frame tag authenticates
 * each payload but does not cipher it.
 *
 * Per-frame payload: byte[0] is the real length L (0..245) and the next L
 * bytes are stream bytes (the rest is zero) - this is what lets a fixed
 * frame size carry a variable-length TCP stream.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_transport.h"
#include "hdgl_wire.h"
#include "hdgl_step.h"
#include "../aether/dna.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80                 /* linux/netfilter_ipv4.h: the address a REDIRECTed connection was really going to */
#endif

#define ZH_TUNNEL_MAX_STREAMS    512
#define ZH_TUNNEL_RING_FRAMES    2048       /* sealed frames kept until the peer acknowledges them: 512 KiB per stream, also the window */
#define ZH_TUNNEL_BATCH          24         /* 256-byte wire frames per DATA request: 6 KiB, under the 8 KB front door read buffer */
#define ZH_TUNNEL_RESYNC_MAX     ZH_TUNNEL_BATCH
#define ZH_TUNNEL_IDLE_S         600
/* The waterfall: seven rungs S0..S6, as in the AWN-01 ladder. Each rung is
 * one persistent connection to the peer that carries frames back to back
 * without waiting for each answer; a stream always rides rung
 * stream_id % 7, so its frames arrive in order, and different streams run
 * side by side as parallel channels. */
#define ZH_TUNNEL_RUNGS          7
#define ZH_TUNNEL_LANE_PEERS     8
#define ZH_TUNNEL_LANE_OUT       (1u << 20)  /* bytes queued on one rung */
#define ZH_TUNNEL_LANE_INFLIGHT  1024        /* requests awaiting an answer on one rung */
#define ZH_TUNNEL_NONE           UINT64_MAX
#define ZH_TUNNEL_LANE_IN        (ZH_TUNNEL_REPLY_MAX + 4096)
#define ZH_TUNNEL_OUTBOX         (1u << 20)  /* frames waiting for a peer behind NAT to poll */
#define ZH_TUNNEL_NAT_MAX        8
#define ZH_TUNNEL_PUMP_RAW_MAX   (256u << 10) /* stream bytes coded per pump, at most */

enum { TUN_OP_OPEN = 1, TUN_OP_OPEN_ACK = 2, TUN_OP_CLOSE = 3, TUN_OP_DATA = 4, TUN_OP_RESYNC_REQ = 5, TUN_OP_RESYNC_DATA = 6,
       TUN_OP_POLL = 7 /* from a peer behind NAT: "send me what you have" - the answer carries it */,
       TUN_OP_GEN_RESET = 8 /* the shared genome of this direction starts again, at epoch arg */ };

typedef struct __attribute__((packed)) {
    uint32_t stream_id;
    uint8_t  op;
    uint8_t  _pad[3];
    uint64_t arg;    /* DATA/RESYNC_DATA: index of the first wire frame carried. RESYNC_REQ: first index wanted. OPEN/OPEN_ACK: sender's nonce. */
} tun_hdr_t;

typedef struct {
    int           in_use;
    uint32_t      stream_id;
    uint32_t      peer_ip;         /* network order */
    int           local_fd;        /* accepted (home side) or dialed-out (public-host side) */
    int           established;     /* both tx/rx keyed - see OPEN/OPEN_ACK below */
    int           is_origin;       /* 1 = we accepted the local app connection and sent OPEN */
    int           shared;          /* 1 = this stream codes with its peer's shared genome (every exit connection to that peer teaches and uses the same one) */
    char          dest[96];        /* "a.b.c.d:port" or "[v6]:port" this stream's OPEN named (transparent mode); empty = ZH_TUNNEL_DEST */
    hdgl_wire_t   tx;               /* seals local_fd's bytes into 256-byte Tafel frames we send */
    hdgl_wire_t   rx;               /* opens the peer's frames into local_fd's bytes */
    uint8_t      *sent;             /* ring of our last ZH_TUNNEL_RING_FRAMES sealed frames, by index, for resend */
    dna_t           *gtx, *grx;     /* the genome (aether/dna.h), one per direction: it replaces the living libraries */
    uint8_t         *gacc; size_t glen;   /* coded bytes of a record still arriving */
    time_t        last_activity;
    int           local_eof;          /* local side finished: close once the peer has every frame */
    uint64_t      raw_out;            /* stream bytes sent, before STEP coding */
    uint64_t      acked;              /* our frames below this index the peer has answered for */
    uint64_t      resend_from;        /* ZH_TUNNEL_NONE, or the first frame to send again (rung failed) */
    uint64_t      resync_asked_from;  /* last gap we asked the peer to fill */
    time_t        resync_asked_at;
} tun_stream_t;

static int       g_enabled;
static int       g_listen_fd = -1;
static int       g_listen6_fd = -1;      /* ZH_TUNNEL_V6: the same listener on [::], for the IPv6 TCP a gateway redirects to it */
static int       g_v6;
static uint32_t  g_peer_ip;         /* ZH_TUNNEL_PEER, network order - home side only */
/* ---- the exit: every TCP connection a LAN device makes, carried through the mesh tunnel and dialed from the exit node ----
 * ZH_TUNNEL_TRANSPARENT=1 (home node, which is the LAN's gateway; its firewall REDIRECTs every TCP connection to the listener): the connection's real destination
 * (SO_ORIGINAL_DST) goes in OPEN instead of the fixed ZH_TUNNEL_DEST. A destination the sinkhole never answered for is refused, so nothing gets past the
 * sinkhole by hardcoded address (or DNS-over-HTTPS/TLS to an address it did not give out). ZH_TUNNEL_EXIT=1 (exit node): dial only public addresses. */
static int g_transparent, g_exit;
typedef struct { uint32_t ip; time_t until; } seen_ip_t;
#define SEEN_N 65536
static seen_ip_t *g_seen;
static uint64_t g_refused_dst;
static void seen_note(uint32_t ip, time_t until) {
    if (!g_seen || ip == 0) return;
    uint32_t h = (ip * 2654435761u) >> 16;
    for (int k = 0; k < 8; k++) { seen_ip_t *e = &g_seen[(h + (uint32_t)k) & (SEEN_N - 1)]; if (e->ip == ip || e->ip == 0 || e->until < time(NULL)) { e->ip = ip; if (until > e->until) e->until = until; return; } }
    g_seen[h & (SEEN_N - 1)].ip = ip; g_seen[h & (SEEN_N - 1)].until = until;
}
static int seen_has(uint32_t ip) {
    uint32_t h = (ip * 2654435761u) >> 16;
    for (int k = 0; k < 8; k++) { seen_ip_t *e = &g_seen[(h + (uint32_t)k) & (SEEN_N - 1)]; if (e->ip == ip && e->until >= time(NULL)) return 1; }
    return 0;
}
static int public_v4(uint32_t ip_be) {
    uint32_t a = ntohl(ip_be); uint8_t o1 = (uint8_t)(a >> 24), o2 = (uint8_t)(a >> 16);
    if (o1 == 0 || o1 == 10 || o1 == 127 || o1 >= 224) return 0;
    if (o1 == 169 && o2 == 254) return 0;
    if (o1 == 172 && o2 >= 16 && o2 <= 31) return 0;
    if (o1 == 192 && o2 == 168) return 0;
    if (o1 == 100 && o2 >= 64 && o2 <= 127) return 0;
    return 1;
}
/* the same for IPv6: the AAAA records the sinkhole gave out. Global unicast only (2000::/3), without documentation, 6to4 and Teredo space. */
typedef struct { uint8_t ip[16]; time_t until; } seen6_t;
#define SEEN6_N 16384
static seen6_t *g_seen6;
static uint32_t h6(const uint8_t *b) { uint32_t h = 2166136261u; for (int i = 0; i < 16; i++) { h ^= b[i]; h *= 16777619u; } return h ^ (h >> 15); }
static void seen6_note(const uint8_t *ip, time_t until) {
    if (!g_seen6) return;
    uint32_t h = h6(ip);
    for (int k = 0; k < 8; k++) { seen6_t *e = &g_seen6[(h + (uint32_t)k) & (SEEN6_N - 1)]; if (memcmp(e->ip, ip, 16) == 0 || e->until < time(NULL)) { memcpy(e->ip, ip, 16); if (until > e->until || e->until < time(NULL)) e->until = until; return; } }
    seen6_t *e = &g_seen6[h & (SEEN6_N - 1)]; memcpy(e->ip, ip, 16); e->until = until;
}
static int seen6_has(const uint8_t *ip) {
    if (!g_seen6) return 0;
    uint32_t h = h6(ip);
    for (int k = 0; k < 8; k++) { seen6_t *e = &g_seen6[(h + (uint32_t)k) & (SEEN6_N - 1)]; if (memcmp(e->ip, ip, 16) == 0 && e->until >= time(NULL)) return 1; }
    return 0;
}
static int public_v6(const uint8_t *b) {
    if ((b[0] & 0xE0) != 0x20) return 0;
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return 0;   /* 2001:db8::/32 documentation */
    if (b[0] == 0x20 && b[1] == 0x02) return 0;                                   /* 2002::/16 6to4 */
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0) return 0;          /* 2001::/32 Teredo */
    return 1;
}
/* called by the sinkhole for every reply it sends to a client: the A and AAAA records it gave out are the only addresses the exit will open */
static size_t dns_skip_name(const uint8_t *m, size_t n, size_t p) {   /* past a (possibly compressed) name; n+1 if it runs off the end */
    while (p < n) {
        if (m[p] == 0) return p + 1;
        if ((m[p] & 0xC0) == 0xC0) return p + 2 <= n ? p + 2 : n + 1;
        p += (size_t)m[p] + 1;
    }
    return n + 1;
}
void zh_tunnel_learn_answer(const uint8_t *m, size_t n) {
    if (!g_transparent || !g_seen || n < 12 || (m[3] & 0x0F) != 0) return;
    unsigned qd = (unsigned)(m[4] << 8 | m[5]), an = (unsigned)(m[6] << 8 | m[7]); size_t p = 12;
    for (unsigned i = 0; i < qd; i++) { p = dns_skip_name(m, n, p) + 4; if (p > n) return; }
    for (unsigned i = 0; i < an; i++) {
        p = dns_skip_name(m, n, p); if (p + 10 > n) return;
        unsigned type = (unsigned)(m[p] << 8 | m[p + 1]), rl = (unsigned)(m[p + 8] << 8 | m[p + 9]);
        uint32_t ttl = (uint32_t)m[p + 4] << 24 | (uint32_t)m[p + 5] << 16 | (uint32_t)m[p + 6] << 8 | m[p + 7]; p += 10;
        if (p + rl > n) return;
        if (type == 28 && rl == 16 && public_v6(m + p)) seen6_note(m + p, time(NULL) + (ttl < 300 ? 300 : ttl > 86400 ? 86400 : (time_t)ttl) + 600);
        if (type == 1 && rl == 4) { uint32_t ip; memcpy(&ip, m + p, 4); if (public_v4(ip)) seen_note(ip, time(NULL) + (ttl < 300 ? 300 : ttl > 86400 ? 86400 : (time_t)ttl) + 600); }
        p += rl;
    }
}

static char      g_dest[128];       /* ZH_TUNNEL_DEST, "host:port" text, sent verbatim in OPEN */
static uint32_t  g_next_stream_id = 1;
static tun_stream_t g_streams[ZH_TUNNEL_MAX_STREAMS];

static const char *envs(const char *k, const char *d) { const char *v = getenv(k); return (v && *v) ? v : d; }

static uint64_t rand_nonce(void) {
    uint64_t v = 0;
    for (int i = 0; i < 4; i++) v = (v << 16) | zh_rand16();
    return v;
}

static tun_stream_t *stream_find(uint32_t peer_ip, uint32_t stream_id) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++)
        if (g_streams[i].in_use && g_streams[i].peer_ip == peer_ip && g_streams[i].stream_id == stream_id)
            return &g_streams[i];
    return NULL;
}

static tun_stream_t *stream_alloc(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) if (!g_streams[i].in_use) return &g_streams[i];
    return NULL;
}

/* Control replies (OPEN_ACK, CLOSE, RESYNC_*) are queued and sent from the
 * main loop, never from inside a frame handler: the peer that sent us the
 * frame is still blocked waiting for our HTTP response, so a nested send
 * back to it deadlocks both nodes until the socket timeout. */
#define ZH_TUNNEL_CTLQ 128
typedef struct { uint32_t peer_ip, stream_id; uint8_t op; uint64_t arg; } tun_ctl_t;
static tun_ctl_t g_ctlq[ZH_TUNNEL_CTLQ];
static int g_debug = 0;
static int g_ctlq_n = 0;

static void queue_ctl(uint32_t peer_ip, uint32_t stream_id, uint8_t op, uint64_t arg) {
    if (g_ctlq_n >= ZH_TUNNEL_CTLQ) return;            /* full: the peer's idle timeout cleans up */
    g_ctlq[g_ctlq_n++] = (tun_ctl_t){ peer_ip, stream_id, op, arg };
}

static void stream_close(tun_stream_t *s, int notify_peer) {
    if (!s->in_use) return;
    if (notify_peer) queue_ctl(s->peer_ip, s->stream_id, TUN_OP_CLOSE, 0);
    if (s->local_fd >= 0) close(s->local_fd);
    free(s->sent);
    if (s->gtx) { dna_free(s->gtx); free(s->gtx); }
    if (s->grx) { dna_free(s->grx); free(s->grx); }
    free(s->gacc);
    memset(s, 0, sizeof(*s));
    s->local_fd = -1;
}

/* The genome a stream codes with (it replaces the living libraries): each direction starts empty and learns from that direction's bytes, in order, on both ends.
 * A record is [varint (count << 1 | raw)] then either `count` raw bytes (the genome has nothing to say about them, and still takes them in) or `count` 9-bit
 * symbols packed LSB first. A stream's frames are opened in order (repeats skipped, a gap asks for a resend), which is what the genome needs. */
#define GEN_REC_MAX 4700
static dna_t *gen_new(void) { dna_t *g = calloc(1, sizeof *g); if (g && dna_init(g, 1)) { free(g); g = NULL; } if (g) dna_commit(g); return g; }
/* ---- the shared genome: one per peer and direction, taught and used by every shared stream (the exit's connections) -------------------------------
 * A genome learns from its bytes in order, so both ends must apply every record in the same order. Records of one stream arrive in order, records of
 * different streams do not: so each carries an epoch and a number g (assigned when it is coded, in coding order), and the receiver applies them strictly by g,
 * holding any that arrive early. A record lost for good (its stream was torn down with frames in flight) would stall everything behind it: after
 * PG_STALL_S the receiver starts a new epoch (TUN_OP_GEN_RESET), both ends begin an empty genome and the shared streams of that peer are closed.
 * Memory is the point: a genome per stream cost about 9 MB each and filled up container 100; a shared one is bounded however many tabs are open. */
#define PG_MAX      8
#define PEND_MAX    256
#define PG_STALL_S  3
#define GEN_HDR_X   5                       /* epoch (1 byte) and g (4 bytes) after the varint, in a shared stream's record */
typedef struct { uint32_t g, sid; uint16_t cnt, blen; uint8_t raw; uint8_t *body; } pend_t;
typedef struct {
    int used; uint32_t ip; dna_t *gtx, *grx; uint8_t tx_epoch, rx_epoch; uint32_t tx_g, rx_g; uint32_t boot; int have_boot;
    pend_t pend[PEND_MAX]; int npend; time_t stall_at, reset_sent;
} peer_gen_t;
static peer_gen_t g_pg[PG_MAX];
static uint64_t g_gen_resets;
static uint32_t g_boot;                       /* this process's id, sent in every shared OPEN: a peer that sees a new one knows the other side started again */
static peer_gen_t *pg_get(uint32_t ip) {
    peer_gen_t *free_ = NULL;
    for (int i = 0; i < PG_MAX; i++) { if (g_pg[i].used && g_pg[i].ip == ip) return &g_pg[i]; if (!g_pg[i].used && !free_) free_ = &g_pg[i]; }
    if (!free_) return NULL;
    memset(free_, 0, sizeof *free_);
    if (!(free_->gtx = gen_new()) || !(free_->grx = gen_new())) { if (free_->gtx) { dna_free(free_->gtx); free(free_->gtx); } return NULL; }
    free_->used = 1; free_->ip = ip; return free_;
}
static void pg_reset_tx(peer_gen_t *pg, uint8_t epoch) {
    dna_t *g = gen_new(); if (!g) return;
    dna_free(pg->gtx); free(pg->gtx); pg->gtx = g; pg->tx_g = 0; pg->tx_epoch = epoch;
}
static void pg_reset_rx(peer_gen_t *pg, uint8_t epoch) {
    dna_t *g = gen_new(); if (!g) return;
    dna_free(pg->grx); free(pg->grx); pg->grx = g; pg->rx_g = 0; pg->rx_epoch = epoch;
    for (int i = 0; i < pg->npend; i++) {                    /* a stream that was waiting on records has lost them: it ends (the others carry on, in the new epoch) */
        tun_stream_t *t = stream_find(pg->ip, pg->pend[i].sid); if (t) stream_close(t, 1);
        free(pg->pend[i].body);
    }
    pg->npend = 0; pg->stall_at = 0;
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) if (g_streams[i].in_use && g_streams[i].shared && g_streams[i].peer_ip == pg->ip && g_streams[i].glen) stream_close(&g_streams[i], 1);   /* mid-record */
}
/* the sender's side of a restart: a stream with frames still unanswered may have records the receiver dropped; it ends. A stream with nothing in flight carries on. */
static void shared_close_inflight(uint32_t ip) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *t = &g_streams[i];
        if (t->in_use && t->shared && t->peer_ip == ip && (t->acked < t->tx.index || t->resend_from != ZH_TUNNEL_NONE)) stream_close(t, 1);
    }
}
/* the receiver of a direction starts a new epoch: its half now, the sender's on the RESET it is sent */
static void pg_fail(peer_gen_t *pg) {
    uint8_t e = (uint8_t)(pg->rx_epoch + 1);
    pg_reset_rx(pg, e); g_gen_resets++;
    if (g_debug) fprintf(stderr, "[ZH] tunnel: the shared genome with a peer starts again (epoch %u)\n", e);
    queue_ctl(pg->ip, 0, TUN_OP_GEN_RESET, e); pg->reset_sent = time(NULL);
}
static int stream_libraries(tun_stream_t *s, int tx, int rx) {
    if (s->shared) { if (rx && !s->gacc && !(s->gacc = malloc(GEN_REC_MAX + 16))) return -1; (void)tx; return pg_get(s->peer_ip) ? 0 : -1; }
    if (tx && !s->gtx && !(s->gtx = gen_new())) return -1;
    if (rx && !s->grx && (!(s->grx = gen_new()) || !(s->gacc = malloc(GEN_REC_MAX + 16)))) return -1;
    return 0;
}
static size_t gen_encode(tun_stream_t *st, const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    uint16_t sym[HDGL_STEP_BLOCK + 8]; size_t used = 0, o = 0; dna_t *g = st->gtx;
    if (n == 0 || n > HDGL_STEP_BLOCK) return 0;
    peer_gen_t *pg = NULL; size_t xl = 0;
    if (st->shared) { pg = pg_get(st->peer_ip); if (!pg) return 0; g = pg->gtx; xl = GEN_HDR_X; }
    int m = dna_encode(g, in, n, sym, (int)n + 2, &used);
    if (used != n) { dna_rollback(g); return 0; }
    size_t packed = ((size_t)m * 9 + 7) / 8; int raw = packed >= n; size_t cnt = raw ? n : (size_t)m, body = raw ? n : packed;
    size_t v = cnt << 1 | (size_t)raw; uint8_t hd[4]; size_t hl = 0; do { uint8_t c = v & 0x7F; v >>= 7; hd[hl++] = (uint8_t)(c | (v ? 0x80 : 0)); } while (v);
    if (cap < hl + xl + body) { dna_rollback(g); return 0; }
    memcpy(out, hd, hl); o = hl;
    if (pg) { out[o] = pg->tx_epoch; out[o + 1] = (uint8_t)pg->tx_g; out[o + 2] = (uint8_t)(pg->tx_g >> 8); out[o + 3] = (uint8_t)(pg->tx_g >> 16); out[o + 4] = (uint8_t)(pg->tx_g >> 24); o += xl; }
    if (raw) memcpy(out + o, in, n);
    else { memset(out + o, 0, body); for (int i = 0; i < m; i++) for (int b = 0; b < 9; b++) if (sym[i] >> b & 1) { size_t bit = (size_t)i * 9 + (size_t)b; out[o + bit / 8] |= (uint8_t)(1u << (bit % 8)); } }
    dna_commit(g); if (pg) pg->tx_g++; return o + body;
}
/* feed coded bytes in arrival order; returns decoded bytes, or -1 if a record is malformed */
static long gen_decode(tun_stream_t *s, const uint8_t *in, size_t n, uint8_t *out, size_t out_cap) {
    static uint8_t tmp[1 << 20]; static uint16_t sym[HDGL_STEP_BLOCK + 8]; size_t got = 0;
    if (s->glen + n > GEN_REC_MAX + 16) { if (n > GEN_REC_MAX + 16) return -1; }
    while (n || s->glen) {
        size_t take = GEN_REC_MAX + 16 - s->glen; if (take > n) take = n; memcpy(s->gacc + s->glen, in, take); s->glen += take; in += take; n -= take;
        size_t v = 0, hl = 0; int sh = 0, have = 0;
        while (hl < s->glen && hl < 4) { v |= (size_t)(s->gacc[hl] & 0x7F) << sh; sh += 7; if (!(s->gacc[hl++] & 0x80)) { have = 1; break; } }
        if (!have) { if (hl >= 4) return -1; if (n == 0) break; continue; }
        size_t cnt = v >> 1; int raw = (int)(v & 1); if (cnt == 0 || cnt > HDGL_STEP_BLOCK) return -1;
        size_t body = raw ? cnt : (cnt * 9 + 7) / 8; if (hl + body > GEN_REC_MAX + 16) return -1;
        if (s->glen < hl + body) { if (n == 0) break; continue; }
        const uint8_t *b = s->gacc + hl; size_t nb;
        if (raw) { size_t used = 0; dna_encode(s->grx, b, cnt, sym, (int)cnt + 2, &used); if (used != cnt) { dna_rollback(s->grx); return -1; } memcpy(tmp, b, cnt); nb = cnt; }
        else {
            for (size_t i = 0; i < cnt; i++) { uint16_t x = 0; for (int k = 0; k < 9; k++) { size_t bit = i * 9 + (size_t)k; if (b[bit / 8] >> (bit % 8) & 1) x |= (uint16_t)(1u << k); } sym[i] = x; }
            long r = dna_decode(s->grx, sym, (int)cnt, tmp); if (r < 0 || r > HDGL_STEP_BLOCK) { dna_rollback(s->grx); return -1; } nb = (size_t)r;
        }
        dna_commit(s->grx);
        if (got + nb > out_cap) return -1;
        memcpy(out + got, tmp, nb); got += nb;
        memmove(s->gacc, s->gacc + hl + body, s->glen - hl - body); s->glen -= hl + body;
    }
    return (long)got;
}

/* Write every byte to a stream's local socket. The socket is non-blocking,
 * so a full send buffer (or a dial still completing) returns EAGAIN; wait
 * for it instead of dropping the bytes, which used to corrupt the stream. */
static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w > 0) { p += w; n -= (size_t)w; continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOTCONN || errno == EINTR)) {
            struct pollfd pf = { .fd = fd, .events = POLLOUT };
            if (poll(&pf, 1, 2000) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int send_tunnel_frame(uint32_t peer_ip, const tun_hdr_t *hdr, const uint8_t *extra, size_t extra_len) {
    if (!ZH.srv) return -1;
    uint8_t payload[sizeof(tun_hdr_t) + ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME];
    if (sizeof(*hdr) + extra_len > sizeof(payload)) return -1;
    memcpy(payload, hdr, sizeof(*hdr));
    if (extra && extra_len) memcpy(payload + sizeof(*hdr), extra, extra_len);

    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = zchg_FRAME_VERSION;
    f.header.type = zchg_FRAME_TUNNEL;
    f.header.source_ip = ZH.srv->local_ip;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.payload = payload;
    f.payload_len = sizeof(*hdr) + extra_len;
    f.header.payload_len = (uint32_t)f.payload_len;

    zchg_frame_t *resp = NULL;
    int rc = zchg_client_send_frame(ZH.srv, peer_ip, 0, &f, &resp, NULL);
    if (resp) { if (resp->payload) free(resp->payload); free(resp); }
    return rc;
}

/* ---- the waterfall rungs ------------------------------------------------- */

typedef struct { uint32_t stream_id; uint8_t op; uint64_t arg; uint32_t nf; } lane_req_t;
typedef struct {
    int        fd;
    uint32_t   peer_ip;
    int        rung;
    uint8_t   *out;            /* requests not yet taken by the kernel */
    size_t     out_len, out_off;
    lane_req_t q[ZH_TUNNEL_LANE_INFLIGHT];   /* sent, awaiting their answers, oldest first */
    int        q_head, q_n;
    char      *in;             /* answers being read; a POLL's answer carries frames */
    size_t     in_len;
    time_t     failed_at;
    uint64_t   sent_reqs, acked_reqs;
} tun_lane_t;
static tun_lane_t g_lanes[ZH_TUNNEL_LANE_PEERS * ZH_TUNNEL_RUNGS];

static tun_lane_t *lane_for(uint32_t peer_ip, int rung) {
    tun_lane_t *free_l = NULL;
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++) {
        tun_lane_t *l = &g_lanes[i];
        if (l->peer_ip == peer_ip && l->rung == rung && l->peer_ip) return l;
        if (!l->peer_ip && !free_l) free_l = l;
    }
    if (!free_l) return NULL;
    memset(free_l, 0, sizeof(*free_l));
    free_l->fd = -1; free_l->peer_ip = peer_ip; free_l->rung = rung;
    return free_l;
}

static int lane_rung(uint32_t stream_id) { return (int)(stream_id % ZH_TUNNEL_RUNGS); }

static void queue_ctl(uint32_t peer_ip, uint32_t stream_id, uint8_t op, uint64_t arg);
static void take_polled(tun_lane_t *l, const uint8_t *p, size_t n);
static int g_polls_inflight;                     /* POLLs awaiting their answer (we are behind NAT) */

/* A rung broke: everything still waiting on it is sent again on a new one -
 * DATA from the stream's ring of sealed frames, control ops re-queued. */
static void lane_fail(tun_lane_t *l, const char *why) {
    if (g_debug) fprintf(stderr, "[ZH] tunnel: rung S%d to peer %08x failed (%s), %d requests in flight\n", l->rung, l->peer_ip, why, l->q_n);
    if (l->fd >= 0) close(l->fd);
    l->fd = -1;
    for (int k = 0; k < l->q_n; k++) {
        lane_req_t *r = &l->q[(l->q_head + k) % ZH_TUNNEL_LANE_INFLIGHT];
        tun_stream_t *s = stream_find(l->peer_ip, r->stream_id);
        if (r->op == TUN_OP_DATA || r->op == TUN_OP_RESYNC_DATA) {
            if (s && (s->resend_from == ZH_TUNNEL_NONE || r->arg < s->resend_from)) s->resend_from = r->arg;
        } else if (r->op == TUN_OP_POLL) {
            /* polling restarts by itself */
        } else if (r->op != TUN_OP_CLOSE || !s) {
            queue_ctl(l->peer_ip, r->stream_id, r->op, r->arg);
        }
    }
    for (int k = 0; k < l->q_n; k++)
        if (l->q[(l->q_head + k) % ZH_TUNNEL_LANE_INFLIGHT].op == TUN_OP_POLL && g_polls_inflight > 0) g_polls_inflight--;
    l->q_n = 0; l->q_head = 0;
    l->out_len = l->out_off = 0;
    l->in_len = 0;
    l->failed_at = time(NULL);
}

static void lane_flush(tun_lane_t *l) {
    while (l->fd >= 0 && l->out_off < l->out_len) {
        ssize_t w = send(l->fd, l->out + l->out_off, l->out_len - l->out_off, MSG_NOSIGNAL);
        if (w > 0) { l->out_off += (size_t)w; continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
        lane_fail(l, "write");
        return;
    }
    if (l->out_off == l->out_len) l->out_off = l->out_len = 0;
}

static void lane_on_answer(tun_lane_t *l, const lane_req_t *r, int status) {
    l->acked_reqs++;
    if (r->op != TUN_OP_DATA && r->op != TUN_OP_RESYNC_DATA) return;
    tun_stream_t *s = stream_find(l->peer_ip, r->stream_id);
    if (!s) return;
    if (status >= 200 && status < 300) {
        if (r->arg + r->nf > s->acked) s->acked = r->arg + r->nf;
    } else {
        if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u frames %llu+%u answered %d, sending again\n", s->stream_id, (unsigned long long)r->arg, r->nf, status);
        if (s->resend_from == ZH_TUNNEL_NONE || r->arg < s->resend_from) s->resend_from = r->arg;   /* refused (e.g. stale timestamp) */
    }
}

/* Read the peer's answers, one per request, in order. */
static void lane_read(tun_lane_t *l) {
    for (;;) {
        if (l->in_len >= ZH_TUNNEL_LANE_IN) { lane_fail(l, "answer too large"); return; }
        ssize_t n = recv(l->fd, l->in + l->in_len, ZH_TUNNEL_LANE_IN - l->in_len, 0);
        if (n == 0) { lane_fail(l, "closed"); return; }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            lane_fail(l, "read"); return;
        }
        l->in_len += (size_t)n;
        for (;;) {
            char *end = NULL;
            for (size_t i = 0; i + 3 < l->in_len; i++)
                if (memcmp(l->in + i, "\r\n\r\n", 4) == 0) { end = l->in + i; break; }
            if (!end) break;
            size_t hl = (size_t)(end - l->in) + 4, cl = 0;
            int status = (l->in_len > 12 && memcmp(l->in, "HTTP/", 5) == 0) ? atoi(strchr(l->in, ' ') + 1) : 0;
            for (char *p = l->in; p < end; p++)
                if ((p == l->in || p[-1] == '\n') && strncasecmp(p, "Content-Length:", 15) == 0) { cl = strtoul(p + 15, NULL, 10); break; }
            if (l->in_len < hl + cl) break;
            if (l->q_n > 0) {
                lane_req_t r = l->q[l->q_head];
                l->q_head = (l->q_head + 1) % ZH_TUNNEL_LANE_INFLIGHT; l->q_n--;
                lane_on_answer(l, &r, status);
                if (r.op == TUN_OP_POLL) take_polled(l, (const uint8_t *)l->in + hl, status == 200 ? cl : 0);
            }
            memmove(l->in, l->in + hl + cl, l->in_len - hl - cl);
            l->in_len -= hl + cl;
        }
    }
}

static int lane_open(tun_lane_t *l) {
    if (l->fd >= 0) return 0;
    if (l->failed_at && time(NULL) - l->failed_at < 1) return -1;    /* at most one redial a second */
    if (!l->out && !(l->out = malloc(ZH_TUNNEL_LANE_OUT))) return -1;
    if (!l->in && !(l->in = malloc(ZH_TUNNEL_LANE_IN))) return -1;
    int fd = zchg_transport_socket_connect(l->peer_ip, ZH.srv->port, ZH.srv->local_ip);
    if (fd < 0) { l->failed_at = time(NULL); return -1; }
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int big = 4 << 20;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    l->fd = fd; l->out_len = l->out_off = 0; l->in_len = 0; l->q_n = 0; l->q_head = 0;
    if (g_debug) fprintf(stderr, "[ZH] tunnel: rung S%d to peer %08x open\n", l->rung, l->peer_ip);
    return 0;
}

/* ---- peers behind NAT ---------------------------------------------------
 * Without WireGuard the home node is behind its router: it can dial the
 * public node, never the other way round. So the home node keeps polling
 * on rung S0 while it has streams, and the public node answers each POLL
 * with the frames it has queued for it, in order, signed like any other. */
static uint32_t g_nat[ZH_TUNNEL_NAT_MAX];
static int      g_nat_n;
static int      g_pull;                          /* we are the one behind NAT: poll g_peer_ip */
typedef struct { uint32_t ip; uint8_t *buf; size_t len; } tun_outbox_t;
static tun_outbox_t g_outbox[ZH_TUNNEL_NAT_MAX];
static int      g_last_poll_full;
static struct timespec g_last_poll;

void zh_tunnel_nat_learn(uint32_t ip) {
    if (!ip) return;
    for (int i = 0; i < g_nat_n; i++) if (g_nat[i] == ip) return;
    if (g_nat_n < ZH_TUNNEL_NAT_MAX) { g_nat[g_nat_n++] = ip; if (g_debug) fprintf(stderr, "[ZH] tunnel: a peer that polls us cannot be dialled; its frames go out on its poll reply\n"); }
}

int zh_tunnel_nat_peer(uint32_t ip) {
    for (int i = 0; i < g_nat_n; i++) if (g_nat[i] == ip) return 1;
    return 0;
}

static tun_outbox_t *outbox_for(uint32_t ip) {
    for (int i = 0; i < g_nat_n; i++)
        if (g_nat[i] == ip) {
            tun_outbox_t *o = &g_outbox[i];
            o->ip = ip;
            if (!o->buf && !(o->buf = malloc(ZH_TUNNEL_OUTBOX))) return NULL;
            return o;
        }
    return NULL;
}

/* Queue one signed frame for a NAT peer: [u32 len][serialized frame]. */
static int outbox_put(uint32_t ip, zchg_frame_t *f) {
    tun_outbox_t *o = outbox_for(ip);
    if (!o) return -1;
    f->header.reserved = 0;
    if (zchg_hmac_sign_frame(f, ZH.srv->cluster_secret, ZH.srv->secret_len) != 0) return -1;
    uint8_t *fb = NULL; size_t fl = 0;
    if (zchg_frame_serialize(f, &fb, &fl) != 0) return -1;
    if (o->len + 4 + fl > ZH_TUNNEL_OUTBOX) { free(fb); return -1; }
    o->buf[o->len] = (uint8_t)fl; o->buf[o->len + 1] = (uint8_t)(fl >> 8);
    o->buf[o->len + 2] = (uint8_t)(fl >> 16); o->buf[o->len + 3] = (uint8_t)(fl >> 24);
    memcpy(o->buf + o->len + 4, fb, fl);
    o->len += 4 + fl;
    free(fb);
    return 0;
}

int zh_tunnel_outbox_put(uint32_t ip, zchg_frame_t *f) { return outbox_put(ip, f); }

static int outbox_room(uint32_t ip) {
    tun_outbox_t *o = outbox_for(ip);
    return o && o->len + 8 * 1024 <= ZH_TUNNEL_OUTBOX;
}

size_t zh_tunnel_take_reply(const zchg_frame_t *frame, uint8_t *out, size_t cap) {
    if (!g_enabled || !frame || !frame->payload || frame->payload_len < sizeof(tun_hdr_t)) return 0;
    tun_hdr_t th; memcpy(&th, frame->payload, sizeof(th));
    if (th.op != TUN_OP_POLL) return 0;
    if (zh_converge_admits(frame->header.source_ip)) zh_tunnel_nat_learn(frame->header.source_ip);   /* it polls, so it cannot be dialled */
    tun_outbox_t *o = outbox_for(frame->header.source_ip);
    if (!o || o->len == 0) return 0;
    size_t take = 0;
    while (take + 4 <= o->len) {                     /* whole frames only */
        size_t fl = o->buf[take] | (o->buf[take + 1] << 8) | ((size_t)o->buf[take + 2] << 16) | ((size_t)o->buf[take + 3] << 24);
        if (take + 4 + fl > cap) break;
        take += 4 + fl;
    }
    memcpy(out, o->buf, take);
    memmove(o->buf, o->buf + take, o->len - take);
    o->len -= take;
    return take;
}

/* The answer to our POLL: frames from the public node, each checked like
 * an inbound request (signature, timestamp, sender), then handled. */
static void take_polled(tun_lane_t *l, const uint8_t *p, size_t n) {
    g_polls_inflight = g_polls_inflight > 0 ? g_polls_inflight - 1 : 0;
    g_last_poll_full = n > 0;
    for (size_t i = 0; i + 4 <= n; ) {
        size_t fl = p[i] | (p[i + 1] << 8) | ((size_t)p[i + 2] << 16) | ((size_t)p[i + 3] << 24);
        if (i + 4 + fl > n) break;
        uint8_t *copy = malloc(fl);
        if (!copy) break;
        memcpy(copy, p + i + 4, fl);
        zchg_frame_t f; memset(&f, 0, sizeof(f));
        if (zchg_frame_deserialize(copy, fl, &f) == 0) {
            if (zchg_hmac_verify_frame(&f, ZH.srv->cluster_secret, ZH.srv->secret_len) == 0 &&
                zchg_timestamp_is_valid(f.header.timestamp) && f.header.source_ip == l->peer_ip &&
                (f.header.type == zchg_FRAME_TUNNEL || f.header.type == zchg_FRAME_DNSFWD || f.header.type == zchg_FRAME_LOCK)) {
                if (f.header.type == zchg_FRAME_DNSFWD) zh_hdglfwd_handle_frame(&f); else if (f.header.type == zchg_FRAME_LOCK) zh_converge_handle_frame(&f); else zh_tunnel_handle_frame(&f);
            }
            else if (g_debug) fprintf(stderr, "[ZH] tunnel: dropped a polled frame that did not verify\n");
            free(f.payload);
        }
        free(copy);
        i += 4 + fl;
    }
}

static int lane_send(uint32_t peer_ip, const tun_hdr_t *hdr, const uint8_t *extra, size_t extra_len, uint32_t nf);

/* Keep a POLL in flight to the public node while we have streams with it:
 * up to four back to back while answers come full, else one every 20 ms. */
static void pull_tick(void) {
    if (!g_pull || !g_peer_ip) return;
    int have = 0;
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) if (g_streams[i].in_use && g_streams[i].peer_ip == g_peer_ip) { have = 1; break; }
    if (!have && zh_hdglfwd_pending() > 0) have = 1;       /* a forwarded DNS query is waiting for its answer, which can only ride a POLL */
    if (!have) { g_polls_inflight = 0; return; }
    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
    double since = (now.tv_sec - g_last_poll.tv_sec) + (now.tv_nsec - g_last_poll.tv_nsec) / 1e9;
    int want = g_last_poll_full ? 4 : 1;
    while (g_polls_inflight < want && (g_last_poll_full || since >= 0.02)) {
        tun_hdr_t h; memset(&h, 0, sizeof(h)); h.stream_id = 0; h.op = TUN_OP_POLL;    /* stream 0 rides S0 */
        if (lane_send(g_peer_ip, &h, NULL, 0, 0) != 0) break;
        g_polls_inflight++;
        g_last_poll = now; since = 0;
    }
}

/* Room on a stream's rung for one more full request? */
static int lane_has_room(uint32_t peer_ip, uint32_t stream_id) {
    if (zh_tunnel_nat_peer(peer_ip)) return outbox_room(peer_ip);
    tun_lane_t *l = lane_for(peer_ip, lane_rung(stream_id));
    if (!l) return 0;
    return l->q_n < ZH_TUNNEL_LANE_INFLIGHT - 1 &&
           l->out_len - l->out_off + 1024 + ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME <= ZH_TUNNEL_LANE_OUT;
}

/* Put one tunnel frame on its stream's rung without waiting for the answer.
 * Returns 0 when queued, -1 when no rung could be opened. */
static int lane_send(uint32_t peer_ip, const tun_hdr_t *hdr, const uint8_t *extra, size_t extra_len, uint32_t nf) {
    if (!ZH.srv) return -1;
    int nat = zh_tunnel_nat_peer(peer_ip);
    tun_lane_t *l = NULL;
    if (!nat) {
        l = lane_for(peer_ip, lane_rung(hdr->stream_id));
        if (!l || lane_open(l) != 0) return -1;
        if (l->q_n >= ZH_TUNNEL_LANE_INFLIGHT) return -1;
    }

    uint8_t payload[sizeof(tun_hdr_t) + ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME];
    if (sizeof(*hdr) + extra_len > sizeof(payload)) return -1;
    memcpy(payload, hdr, sizeof(*hdr));
    if (extra && extra_len) memcpy(payload + sizeof(*hdr), extra, extra_len);
    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = zchg_FRAME_VERSION;
    f.header.type = zchg_FRAME_TUNNEL;
    f.header.source_ip = ZH.srv->local_ip;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.payload = payload;
    f.payload_len = sizeof(*hdr) + extra_len;
    f.header.payload_len = (uint32_t)f.payload_len;
    if (nat) {
        if (outbox_put(peer_ip, &f) != 0) return -1;
        if (hdr->op == TUN_OP_DATA || hdr->op == TUN_OP_RESYNC_DATA) {      /* handed over: it rides the next POLL answer */
            tun_stream_t *s = stream_find(peer_ip, hdr->stream_id);
            if (s && hdr->arg + nf > s->acked) s->acked = hdr->arg + nf;
        }
        return 0;
    }
    uint8_t *req = NULL; size_t req_len = 0;
    if (zchg_frame_build_http(ZH.srv, peer_ip, &f, &req, &req_len) != 0) return -1;
    if (l->out_off > 0 && l->out_len + req_len > ZH_TUNNEL_LANE_OUT) {        /* compact */
        memmove(l->out, l->out + l->out_off, l->out_len - l->out_off);
        l->out_len -= l->out_off; l->out_off = 0;
    }
    if (l->out_len + req_len > ZH_TUNNEL_LANE_OUT) { free(req); return -1; }
    memcpy(l->out + l->out_len, req, req_len);
    l->out_len += req_len;
    free(req);
    l->q[(l->q_head + l->q_n) % ZH_TUNNEL_LANE_INFLIGHT] = (lane_req_t){ hdr->stream_id, hdr->op, hdr->arg, nf };
    l->q_n++;
    l->sent_reqs++;
    lane_flush(l);
    return 0;
}

/* Send a tunnel frame: on its rung if one is up, else the old way (one
 * request, wait for the answer). */
static int tunnel_send(uint32_t peer_ip, const tun_hdr_t *hdr, const uint8_t *extra, size_t extra_len, uint32_t nf) {
    if (lane_send(peer_ip, hdr, extra, extra_len, nf) == 0) return 0;
    if (zh_tunnel_nat_peer(peer_ip)) return -1;      /* outbox full: the frames stay in the ring */
    int rc = send_tunnel_frame(peer_ip, hdr, extra, extra_len);
    if (rc == 0 && (hdr->op == TUN_OP_DATA || hdr->op == TUN_OP_RESYNC_DATA)) {
        tun_stream_t *s = stream_find(peer_ip, hdr->stream_id);
        if (s && hdr->arg + nf > s->acked) s->acked = hdr->arg + nf;
    }
    return rc;
}

/* ---- sending: pump bytes already sitting in a stream's local socket into
 * one or more DATA frames (255 real bytes per 256-byte block). --------- */

static int gen_take_shared(tun_stream_t *s, const uint8_t *in, size_t n);
static void ask_resync(tun_stream_t *s, uint32_t peer_ip) {
    /* one outstanding request per gap: every frame after a gap would
     * otherwise queue its own, and replaying hundreds of them at a peer that
     * is busy sending to us is what stalled the live link */
    time_t now = time(NULL);
    if (s->resync_asked_from != s->rx.index || now - s->resync_asked_at >= 2) {
        s->resync_asked_from = s->rx.index;
        s->resync_asked_at = now;
        queue_ctl(peer_ip, s->stream_id, TUN_OP_RESYNC_REQ, s->rx.index);
    }
}

static void stream_pump_out(tun_stream_t *s) {
    if (!s->sent && !(s->sent = malloc((size_t)ZH_TUNNEL_RING_FRAMES * HDGL_WIRE_FRAME))) { stream_close(s, 1); return; }

    /* STEP words on ladder ticks first (hdgl_step.h): read and code until
     * one request's worth of frames is full, so whatever the living
     * library predicts packs more stream bytes into each request. Bounded
     * so one stream cannot hog the loop. */
    uint8_t stage[ZH_TUNNEL_BATCH * HDGL_WIRE_DATA_MAX];
    size_t staged = 0, raw_total = 0;
    int eof = 0;
    while (raw_total < ZH_TUNNEL_PUMP_RAW_MAX) {
        size_t room = sizeof(stage) - staged;
        if (room < GEN_REC_MAX) break;       /* one more full record must fit */
        uint8_t rbuf[HDGL_STEP_BLOCK];
        size_t want = sizeof(rbuf);
        ssize_t n = read(s->local_fd, rbuf, want);
        if (n == 0) { eof = 1; break; }
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) { stream_close(s, 1); return; }
            break;
        }
        raw_total += (size_t)n;
        size_t w = gen_encode(s, rbuf, (size_t)n, stage + staged, sizeof(stage) - staged);
        if (w == 0) { stream_close(s, 1); return; }
        staged += w;
    }

    if (staged > 0) {
        /* One DATA request carries up to ZH_TUNNEL_BATCH sealed frames. */
        uint64_t first = s->tx.index;
        uint8_t frames[ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME];
        size_t nf = 0;
        for (size_t off = 0; off < staged && nf < ZH_TUNNEL_BATCH; nf++) {
            uint8_t *f = frames + nf * HDGL_WIRE_FRAME;
            uint64_t idx = s->tx.index;
            off += hdgl_wire_seal(&s->tx, stage + off, staged - off, f);
            memcpy(s->sent + (idx % ZH_TUNNEL_RING_FRAMES) * HDGL_WIRE_FRAME, f, HDGL_WIRE_FRAME);
        }
        s->raw_out += raw_total;
        tun_hdr_t th; memset(&th, 0, sizeof(th));
        th.stream_id = s->stream_id; th.op = TUN_OP_DATA; th.arg = first;
        int tsrc = tunnel_send(s->peer_ip, &th, frames, nf * HDGL_WIRE_FRAME, (uint32_t)nf);
        if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u sends %zu frame(s) from %llu: %s\n", s->stream_id, nf, (unsigned long long)first, tsrc == 0 ? "sent" : "NOT sent (kept to resend)");
        if (tsrc != 0 &&
            (s->resend_from == ZH_TUNNEL_NONE || first < s->resend_from))
            s->resend_from = first;                       /* kept in the ring: goes again once a rung is up */
        s->last_activity = time(NULL);
    }
    if (eof) {
        if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u local EOF: %llu bytes in %llu frames\n", s->stream_id,
                             (unsigned long long)s->raw_out, (unsigned long long)s->tx.index);
        s->local_eof = 1;                     /* CLOSE goes once every frame is answered (resend_pending) */
    }
}

/* Open a run of wire frames starting at index first and write their bytes
 * to the local socket. A frame we already have is skipped; a gap (frames
 * lost on the way) asks the peer once to resend from where we are. */
static void stream_take_frames(tun_stream_t *s, uint32_t peer_ip, uint64_t first, const uint8_t *frames, size_t nf) {
    for (size_t i = 0; i < nf; i++) {
        uint64_t idx = first + i;
        if (!s->in_use) return;                                        /* a drain closed it */
        if (idx < s->rx.index) continue;                               /* repeat */
        if (idx > s->rx.index) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u gap: frame %llu, expected %llu\n", s->stream_id, (unsigned long long)idx, (unsigned long long)s->rx.index); ask_resync(s, peer_ip); return; }     /* gap */
        uint8_t data[HDGL_WIRE_PAYLOAD];
        int len = hdgl_wire_open(&s->rx, frames + i * HDGL_WIRE_FRAME, data);
        if (len == -2) continue;
        if (len < 0) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u frame %llu does not authenticate\n", s->stream_id, (unsigned long long)idx); ask_resync(s, peer_ip); return; }                /* does not authenticate */
        if (len > 0) {
            static uint8_t plain[HDGL_STEP_BLOCK * (HDGL_WIRE_PAYLOAD / 4 + 2)];
            if (s->shared) { if (gen_take_shared(s, data, (size_t)len) < 0) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u shared genome record refused: closing\n", s->stream_id); stream_close(s, 1); return; } continue; }
            long k = gen_decode(s, data, (size_t)len, plain, sizeof(plain));
            if (k < 0) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u STEP decode failed\n", s->stream_id); stream_close(s, 1); return; }
            if (k > 0 && write_all(s->local_fd, plain, (size_t)k) != 0) { stream_close(s, 1); return; }
        }
    }
    s->last_activity = time(NULL);
}

/* apply, in g order, every record the shared genome now has the turn for; a record's plain bytes go to its stream if that is still open (and are dropped
 * if not: the genome still has to take them in) */
static void pg_drain(peer_gen_t *pg) {
    static uint8_t tmp[1 << 20]; static uint16_t sym[HDGL_STEP_BLOCK + 8]; int progressed = 0;
    for (;;) {
        int k = -1; for (int i = 0; i < pg->npend; i++) if (pg->pend[i].g == pg->rx_g) { k = i; break; }
        if (k < 0) break;
        pend_t r = pg->pend[k]; pg->pend[k] = pg->pend[--pg->npend];
        size_t nb = 0; int bad = 0;
        if (r.raw) { size_t used = 0; dna_encode(pg->grx, r.body, r.cnt, sym, (int)r.cnt + 2, &used); if (used != r.cnt) { dna_rollback(pg->grx); bad = 1; } else { memcpy(tmp, r.body, r.cnt); nb = r.cnt; } }
        else {
            for (size_t i = 0; i < r.cnt; i++) { uint16_t x = 0; for (int b = 0; b < 9; b++) { size_t bit = i * 9 + (size_t)b; if (r.body[bit / 8] >> (bit % 8) & 1) x |= (uint16_t)(1u << b); } sym[i] = x; }
            long d = dna_decode(pg->grx, sym, (int)r.cnt, tmp); if (d < 0 || d > HDGL_STEP_BLOCK) { dna_rollback(pg->grx); bad = 1; } else nb = (size_t)d;
        }
        free(r.body);
        if (bad) { pg_fail(pg); return; }
        dna_commit(pg->grx); pg->rx_g++; progressed = 1;
        tun_stream_t *t = stream_find(pg->ip, r.sid);
        if (t && t->shared && write_all(t->local_fd, tmp, nb) != 0) stream_close(t, 1);
    }
    if (pg->npend == 0) pg->stall_at = 0; else if (progressed || !pg->stall_at) pg->stall_at = time(NULL);
}
/* a shared stream's coded bytes: cut into records (a record may span frames) and hand each to its peer's genome by g */
static int gen_take_shared(tun_stream_t *s, const uint8_t *in, size_t n) {
    peer_gen_t *pg = pg_get(s->peer_ip); if (!pg) return -1;
    if (s->glen + n > GEN_REC_MAX + 16) { if (n > GEN_REC_MAX + 16) return -1; }
    while (n || s->glen) {
        size_t take = GEN_REC_MAX + 16 - s->glen; if (take > n) take = n; memcpy(s->gacc + s->glen, in, take); s->glen += take; in += take; n -= take;
        size_t v = 0, hl = 0; int sh = 0, have = 0;
        while (hl < s->glen && hl < 4) { v |= (size_t)(s->gacc[hl] & 0x7F) << sh; sh += 7; if (!(s->gacc[hl++] & 0x80)) { have = 1; break; } }
        if (!have) { if (hl >= 4) return -1; if (n == 0) break; continue; }
        size_t cnt = v >> 1; int raw = (int)(v & 1); if (cnt == 0 || cnt > HDGL_STEP_BLOCK) return -1;
        size_t body = raw ? cnt : (cnt * 9 + 7) / 8; if (hl + GEN_HDR_X + body > GEN_REC_MAX + 16) return -1;
        if (s->glen < hl + GEN_HDR_X + body) { if (n == 0) break; continue; }
        const uint8_t *x = s->gacc + hl; uint8_t epoch = x[0]; uint32_t g = (uint32_t)x[1] | (uint32_t)x[2] << 8 | (uint32_t)x[3] << 16 | (uint32_t)x[4] << 24;
        if (epoch != pg->rx_epoch) {                                       /* the sender has not heard that we started again: tell it, drop this */
            if (time(NULL) - pg->reset_sent >= 2) { queue_ctl(pg->ip, 0, TUN_OP_GEN_RESET, pg->rx_epoch); pg->reset_sent = time(NULL); }
            return -1;
        }
        if ((int32_t)(g - pg->rx_g) >= 0) {
            if (pg->npend >= PEND_MAX) { pg_fail(pg); return -1; }
            uint8_t *bb = malloc(body); if (!bb) return -1;
            memcpy(bb, x + GEN_HDR_X, body);
            pg->pend[pg->npend++] = (pend_t){ g, s->stream_id, (uint16_t)cnt, (uint16_t)body, (uint8_t)raw, bb };
        }
        memmove(s->gacc, s->gacc + hl + GEN_HDR_X + body, s->glen - hl - GEN_HDR_X - body); s->glen -= hl + GEN_HDR_X + body;
    }
    pg_drain(pg);
    return 0;
}

/* ---- receiving: handle every op of an inbound (already HMAC-verified)
 * TUNNEL frame. Called from zchg_server_handle_frame(). ------------------ */

int zh_tunnel_handle_frame(const zchg_frame_t *frame) {
    if (!g_enabled || !frame || !frame->payload || frame->payload_len < sizeof(tun_hdr_t)) return -1;
    tun_hdr_t th;
    memcpy(&th, frame->payload, sizeof(th));
    const uint8_t *extra = frame->payload + sizeof(th);
    size_t extra_len = frame->payload_len - sizeof(th);
    uint32_t peer_ip = frame->header.source_ip;
    if (g_debug && th.op != TUN_OP_DATA) fprintf(stderr, "[ZH] tunnel: rx op %u stream %u arg %llu\n", th.op, th.stream_id, (unsigned long long)th.arg);

    switch (th.op) {
    case TUN_OP_OPEN: {
        char dest[128];
        size_t dl = extra_len < sizeof(dest) - 1 ? extra_len : sizeof(dest) - 1;
        memcpy(dest, extra, dl); dest[dl] = '\0';
        int ng = 0; uint32_t boot = 0; int have_boot = 0;
        { char *cm = strchr(dest, ','); if (cm) { ng = cm[1] == 's'; char *rr = strstr(cm + 1, ",r"); if (rr) { boot = (uint32_t)strtoul(rr + 2, NULL, 16); have_boot = 1; } *cm = '\0'; } }      /* ",s": the peer's shared genome; ",r<hex>": its process id */

        /* A peer that restarted numbers its streams from 1 again while the streams it had before are still open here (nothing closed them). The new OPEN
         * would sit beside the stale one, and stream_find would keep handing the stale one the new frames: every fetch hung until this node restarted.
         * An OPEN for an id that is in use means the old one is dead: close it, then take the new one. */
        /* The shared genome is kept per peer, and counts from 0 in a process that has just started. If this peer restarted, what we remember of the old
         * process (its genome, its record numbers) makes every record of the new one look like a duplicate and the connection hangs: so a new process id
         * means both halves start again and the old process's streams are closed. (The same peer, a stream later, sends the same id and changes nothing.) */
        if (ng && have_boot) { peer_gen_t *pg = pg_get(peer_ip);
            if (pg && (!pg->have_boot || pg->boot != boot)) {
                if (pg->have_boot) { if (g_debug) fprintf(stderr, "[ZH] tunnel: the peer started again: the shared genome with it starts from empty\n");
                    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) if (g_streams[i].in_use && g_streams[i].shared && g_streams[i].peer_ip == peer_ip) stream_close(&g_streams[i], 0);
                    pg_reset_rx(pg, 0); pg_reset_tx(pg, 0); g_gen_resets++; }
                pg->boot = boot; pg->have_boot = 1; } }
        { tun_stream_t *old = stream_find(peer_ip, th.stream_id); if (old) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u from the peer is reopened: closing the stale one\n", th.stream_id); stream_close(old, 0); } }
        tun_stream_t *s = stream_alloc();
        if (!s) return -1;
        zh_addr_t da; uint16_t dport;
        if (zh_hostport_parse(dest, &da, &dport, 0) != 0 || (da.fam != 4 && da.fam != 6) || dport == 0 || (g_exit && (da.fam == 4 ? !public_v4(*(uint32_t *)da.b) : !public_v6(da.b)))) {   /* the exit node dials public addresses only */
            queue_ctl(peer_ip, th.stream_id, TUN_OP_CLOSE, 0);
            return -1;
        }
        int fd = socket(da.fam == 6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        struct sockaddr_storage ds; socklen_t dsl; memset(&ds, 0, sizeof ds);
        if (da.fam == 6) { struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ds; a6->sin6_family = AF_INET6; a6->sin6_port = htons(dport); memcpy(&a6->sin6_addr, da.b, 16); dsl = sizeof *a6; }
        else { struct sockaddr_in *a4 = (struct sockaddr_in *)&ds; a4->sin_family = AF_INET; a4->sin_port = htons(dport); memcpy(&a4->sin_addr, da.b, 4); dsl = sizeof *a4; }
        int crc = connect(fd, (struct sockaddr *)&ds, dsl);
        if (crc != 0 && errno == EINPROGRESS) {               /* wait for the dial: data may follow at once */
            struct pollfd pf = { .fd = fd, .events = POLLOUT };
            int soerr = 0; socklen_t sl = sizeof(soerr);
            if (poll(&pf, 1, g_exit ? 1500 : 3000) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) crc = 0;
            else errno = soerr ? soerr : ETIMEDOUT;
        }
        if (crc != 0) {
            close(fd);
            queue_ctl(peer_ip, th.stream_id, TUN_OP_CLOSE, 0);
            return -1;
        }

        memset(s, 0, sizeof(*s));
        s->in_use = 1; s->stream_id = th.stream_id; s->peer_ip = peer_ip; s->local_fd = fd; s->is_origin = 0; s->shared = ng;
        s->resend_from = ZH_TUNNEL_NONE;
        uint64_t peer_tx_nonce = rand_nonce();                   /* our tx, their rx */
        hdgl_wire_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, peer_tx_nonce);
        hdgl_wire_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* origin's tx nonce */);
        if (stream_libraries(s, 1, 1) != 0) { stream_close(s, 0); queue_ctl(peer_ip, th.stream_id, TUN_OP_CLOSE, 0); return -1; }
        s->established = 1;
        s->last_activity = time(NULL);

        queue_ctl(peer_ip, th.stream_id, TUN_OP_OPEN_ACK, peer_tx_nonce);
        return 0;
    }
    case TUN_OP_OPEN_ACK: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || s->established) return -1;                     /* unknown/duplicate - ignore, safe */
        hdgl_wire_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* peer's tx nonce */);
        if (stream_libraries(s, 0, 1) != 0) { stream_close(s, 1); return -1; }
        s->established = 1;
        s->last_activity = time(NULL);
        return 0;
    }
    case TUN_OP_CLOSE: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (s) stream_close(s, 0);
        return 0;
    }
    case TUN_OP_DATA:
    case TUN_OP_RESYNC_DATA: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (g_debug) fprintf(stderr, "[ZH] tunnel: data stream %u first frame %llu, %zu frame(s)%s\n", th.stream_id, (unsigned long long)th.arg, extra_len / HDGL_WIRE_FRAME, !s ? ": no such stream" : !s->established ? ": not established" : "");
        if (!s || !s->established) return -1;
        stream_take_frames(s, peer_ip, th.arg, extra, extra_len / HDGL_WIRE_FRAME);
        return 0;
    }
    case TUN_OP_GEN_RESET: {                         /* the peer could not follow our shared genome: ours starts again too */
        peer_gen_t *pg = pg_get(peer_ip); if (!pg) return -1;
        if ((uint8_t)th.arg != pg->tx_epoch) { pg_reset_tx(pg, (uint8_t)th.arg); shared_close_inflight(peer_ip); }
        return 0;
    }
    case TUN_OP_POLL:
        return 0;                                    /* answered by zh_tunnel_take_reply */
    case TUN_OP_RESYNC_REQ: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || !s->established) return -1;
        queue_ctl(peer_ip, th.stream_id, TUN_OP_RESYNC_DATA, th.arg);   /* blocks gathered at send time */
        return 0;
    }
    default:
        return -1;
    }
}

/* ---- local listener (home side only) ------------------------------------ */

static void accept_local(int lfd, int v6) {
    for (;;) {
        int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK);
        if (fd < 0) return;
        char tdest[96] = "";
        if (g_transparent && v6) {                             /* the same for IPv6: the redirected connection's real destination (IP6T_SO_ORIGINAL_DST), only if the sinkhole gave out that AAAA */
            struct sockaddr_in6 od6; socklen_t ol6 = sizeof od6;
            int gs = getsockopt(fd, SOL_IPV6, 80, &od6, &ol6);
            if (gs != 0 || od6.sin6_family != AF_INET6 || !public_v6((const uint8_t *)&od6.sin6_addr) || !seen6_has((const uint8_t *)&od6.sin6_addr)) {
                if (g_debug) fprintf(stderr, "[ZH] tunnel: refused an IPv6 connection (getsockopt %d)\n", gs);
                g_refused_dst++; close(fd); continue;
            }
            char ab6[INET6_ADDRSTRLEN]; inet_ntop(AF_INET6, &od6.sin6_addr, ab6, sizeof ab6);
            snprintf(tdest, sizeof tdest, "[%s]:%u,s,r%08x", ab6, (unsigned)ntohs(od6.sin6_port), (unsigned)g_boot);
        } else if (g_transparent) {                            /* where was this connection really going? only where the sinkhole sent it */
            struct sockaddr_in od; socklen_t ol = sizeof od;
            int gs = getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &od, &ol);
            if (gs != 0 || od.sin_family != AF_INET || !public_v4(od.sin_addr.s_addr) || !seen_has(od.sin_addr.s_addr)) {
                if (g_debug) { char ab[INET_ADDRSTRLEN] = "?"; if (gs == 0) inet_ntop(AF_INET, &od.sin_addr, ab, sizeof ab); fprintf(stderr, "[ZH] tunnel: refused a connection to %s (getsockopt %d, answered-for %d)\n", ab, gs, gs == 0 ? seen_has(od.sin_addr.s_addr) : -1); }
                g_refused_dst++; close(fd); continue;
            }
            char ab[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &od.sin_addr, ab, sizeof ab); snprintf(tdest, sizeof tdest, "%s:%u,s,r%08x", ab, (unsigned)ntohs(od.sin_port), (unsigned)g_boot);
        }
        tun_stream_t *s = stream_alloc();
        if (!s) { close(fd); continue; }

        memset(s, 0, sizeof(*s));
        s->in_use = 1; s->stream_id = g_next_stream_id++; s->peer_ip = g_peer_ip; s->local_fd = fd; s->is_origin = 1; snprintf(s->dest, sizeof s->dest, "%s", tdest); s->shared = tdest[0] != 0;
        uint64_t our_tx_nonce = rand_nonce();
        hdgl_wire_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, our_tx_nonce);
        if (stream_libraries(s, 1, 0) != 0) { stream_close(s, 0); continue; }
        /* s->rx is initialized once OPEN_ACK brings back the peer's own tx nonce - see TUN_OP_OPEN_ACK above */
        s->established = 0;
        s->last_activity = time(NULL);

        tun_hdr_t oh; memset(&oh, 0, sizeof(oh)); oh.stream_id = s->stream_id; oh.op = TUN_OP_OPEN; oh.arg = our_tx_nonce;
        s->resend_from = ZH_TUNNEL_NONE;
        (void)tunnel_send(g_peer_ip, &oh, (const uint8_t *)(s->dest[0] ? s->dest : g_dest), strlen(s->dest[0] ? s->dest : g_dest), 0);   /* a lost OPEN is sent again if its rung fails, else ages out via ZH_TUNNEL_IDLE_S */
    }
}

/* ---- lifecycle ------------------------------------------------------------ */

int zh_tunnel_init(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) g_streams[i].local_fd = -1;
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++) g_lanes[i].fd = -1;
    g_enabled = atoi(envs("ZH_TUNNEL", "0")) != 0;
    g_debug = atoi(envs("ZH_TUNNEL_DEBUG", "0")) != 0;
    g_boot = (uint32_t)rand_nonce() | 1;
    if (!g_enabled) return 0;
    {
        char list[512]; snprintf(list, sizeof(list), "%s", envs("ZH_TUNNEL_NAT_PEERS", ""));
        for (char *t = strtok(list, ", "); t && g_nat_n < ZH_TUNNEL_NAT_MAX; t = strtok(NULL, ", ")) {
            struct in_addr a; a.s_addr = zh_key_from_text(t);
            if (a.s_addr != 0) g_nat[g_nat_n++] = a.s_addr;
            else fprintf(stderr, "[ZH] bad ZH_TUNNEL_NAT_PEERS entry '%s'\n", t);
        }
        g_pull = atoi(envs("ZH_TUNNEL_PULL", "0")) != 0;
        if (g_nat_n) fprintf(stderr, "[ZH] tunnel: %d peer(s) behind NAT: they dial in and poll\n", g_nat_n);
        if (g_pull) fprintf(stderr, "[ZH] tunnel: behind NAT: polling the tunnel peer for its frames\n");
    }

    const char *listen_s = getenv("ZH_TUNNEL_LISTEN");
    const char *peer_s = getenv("ZH_TUNNEL_PEER");
    const char *dest_s = getenv("ZH_TUNNEL_DEST");
    g_transparent = atoi(envs("ZH_TUNNEL_TRANSPARENT", "0")) != 0; g_exit = atoi(envs("ZH_TUNNEL_EXIT", "0")) != 0; g_v6 = atoi(envs("ZH_TUNNEL_V6", "0")) != 0;
    if (g_transparent) { g_seen = calloc(SEEN_N, sizeof *g_seen); if (!g_seen) return -1; g_seen6 = calloc(SEEN6_N, sizeof *g_seen6); if (!g_seen6) return -1; if (!dest_s || !*dest_s) dest_s = "0.0.0.0:0"; }

    if (listen_s && *listen_s && (!peer_s || !*peer_s))      /* a cleared ZH_TUNNEL_PEER must not stop the daemon (the safety net would then put the old value back): the entry stays off */
        fprintf(stderr, "[ZH] tunnel: ZH_TUNNEL_LISTEN is set but ZH_TUNNEL_PEER is empty: the tunnel entry stays off\n");
    else if (listen_s && *listen_s) {
        if (!dest_s || !*dest_s) {
            fprintf(stderr, "[ZH] ZH_TUNNEL_LISTEN needs ZH_TUNNEL_PEER and ZH_TUNNEL_DEST too\n");
            return -1;
        }
        zh_addr_t la; uint16_t lport;
        if (zh_hostport_parse(listen_s, &la, &lport, 0) != 0 || la.fam != 4 || lport == 0) {
            fprintf(stderr, "[ZH] bad ZH_TUNNEL_LISTEN '%s'\n", listen_s); return -1;
        }
        struct in_addr pa; pa.s_addr = zh_key_from_text(peer_s);
        if (pa.s_addr == 0) { fprintf(stderr, "[ZH] bad ZH_TUNNEL_PEER '%s'\n", peer_s); return -1; }
        g_peer_ip = pa.s_addr;
        snprintf(g_dest, sizeof(g_dest), "%s", dest_s);

        g_listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (g_listen_fd < 0) { perror("[ZH] tunnel listen socket"); return -1; }
        int one = 1;
        setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET; sa.sin_port = htons(lport);
        memcpy(&sa.sin_addr, la.b, 4);
        if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(g_listen_fd, 128) != 0) {
            fprintf(stderr, "[ZH] tunnel listen bind/listen failed: %s\n", strerror(errno));
            close(g_listen_fd); g_listen_fd = -1;
            return -1;
        }
        if (g_v6 && g_transparent) {                         /* the IPv6 listener: same port, on [::] only */
            g_listen6_fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (g_listen6_fd >= 0) {
                int on = 1; setsockopt(g_listen6_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on); setsockopt(g_listen6_fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
                struct sockaddr_in6 s6; memset(&s6, 0, sizeof s6); s6.sin6_family = AF_INET6; s6.sin6_port = htons(lport); s6.sin6_addr = in6addr_any;
                if (bind(g_listen6_fd, (struct sockaddr *)&s6, sizeof s6) != 0 || listen(g_listen6_fd, 128) != 0) {
                    fprintf(stderr, "[ZH] tunnel: the IPv6 listener on port %u failed: %s (IPv4 stays up)\n", (unsigned)lport, strerror(errno));
                    close(g_listen6_fd); g_listen6_fd = -1;
                } else fprintf(stderr, "[ZH] tunnel: IPv6 listener on [::]:%u\n", (unsigned)lport);
            }
        }
        fprintf(stderr, "[ZH] tunnel: %s -> peer %s -> dest %s\n", listen_s, peer_s, g_dest);
    } else {
        fprintf(stderr, "[ZH] tunnel: no ZH_TUNNEL_LISTEN - this node will only answer inbound OPEN requests from peers\n");
    }
    return 0;
}

static void flush_ctl(void) {
    int n = g_ctlq_n; g_ctlq_n = 0;
    for (int i = 0; i < n; i++) {
        tun_ctl_t c = g_ctlq[i];
        tun_hdr_t h; memset(&h, 0, sizeof(h)); h.stream_id = c.stream_id; h.op = c.op; h.arg = c.arg;
        if (g_debug) fprintf(stderr, "[ZH] tunnel: tx op %u stream %u arg %llu\n", c.op, c.stream_id, (unsigned long long)c.arg);
        if (c.op == TUN_OP_RESYNC_DATA) {
            tun_stream_t *s = stream_find(c.peer_ip, c.stream_id);
            if (!s || !s->sent) continue;
            uint64_t oldest = s->tx.index > ZH_TUNNEL_RING_FRAMES ? s->tx.index - ZH_TUNNEL_RING_FRAMES : 0;
            uint64_t from = c.arg > oldest ? c.arg : oldest;
            if (from >= s->tx.index) continue;
            uint8_t frames[ZH_TUNNEL_RESYNC_MAX * HDGL_WIRE_FRAME];
            size_t nf = 0;
            for (uint64_t i = from; i < s->tx.index && nf < ZH_TUNNEL_RESYNC_MAX; i++, nf++)
                memcpy(frames + nf * HDGL_WIRE_FRAME, s->sent + (i % ZH_TUNNEL_RING_FRAMES) * HDGL_WIRE_FRAME, HDGL_WIRE_FRAME);
            h.arg = from;
            tunnel_send(c.peer_ip, &h, frames, nf * HDGL_WIRE_FRAME, (uint32_t)nf);
        } else if (c.op == TUN_OP_OPEN) {
            tun_stream_t *os = stream_find(c.peer_ip, c.stream_id); const char *od = os && os->dest[0] ? os->dest : g_dest;
            int rc = tunnel_send(c.peer_ip, &h, (const uint8_t *)od, strlen(od), 0);
            if (g_debug) fprintf(stderr, "[ZH] tunnel: tx OPEN again stream %u rc=%d\n", c.stream_id, rc);
        } else {
            int rc = tunnel_send(c.peer_ip, &h, NULL, 0, 0);
            if (g_debug) fprintf(stderr, "[ZH] tunnel: tx op %u stream %u rc=%d errno=%d\n", c.op, c.stream_id, rc, errno);
        }
    }
}

/* Frames a failed or refused request left behind go again, in order, from
 * the stream's ring of sealed frames. */
static void resend_pending(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *s = &g_streams[i];
        if (s->in_use && s->local_eof && s->resend_from == ZH_TUNNEL_NONE && s->acked >= s->tx.index) { stream_close(s, 1); continue; }
        if (!s->in_use || !s->established || s->resend_from == ZH_TUNNEL_NONE || !s->sent) continue;
        uint64_t oldest = s->tx.index > ZH_TUNNEL_RING_FRAMES ? s->tx.index - ZH_TUNNEL_RING_FRAMES : 0;
        if (s->resend_from < oldest) { stream_close(s, 1); continue; }    /* gone from the ring: cannot repair */
        uint64_t from = s->resend_from;
        s->resend_from = ZH_TUNNEL_NONE;
        if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u resend from %llu (tx %llu)\n", s->stream_id, (unsigned long long)from, (unsigned long long)s->tx.index);
        while (from < s->tx.index && lane_has_room(s->peer_ip, s->stream_id)) {
            uint8_t frames[ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME];
            size_t nf = 0;
            for (uint64_t k = from; k < s->tx.index && nf < ZH_TUNNEL_BATCH; k++, nf++)
                memcpy(frames + nf * HDGL_WIRE_FRAME, s->sent + (k % ZH_TUNNEL_RING_FRAMES) * HDGL_WIRE_FRAME, HDGL_WIRE_FRAME);
            tun_hdr_t th; memset(&th, 0, sizeof(th));
            th.stream_id = s->stream_id; th.op = TUN_OP_DATA; th.arg = from;
            if (lane_send(s->peer_ip, &th, frames, nf * HDGL_WIRE_FRAME, (uint32_t)nf) != 0) break;
            from += nf;
        }
        if (from < s->tx.index) s->resend_from = from;
    }
}

void zh_tunnel_fill_fds(fd_set *rd, int *maxfd) {
    if (!g_enabled) return;
    flush_ctl();
    resend_pending();
    pull_tick();
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++) {
        tun_lane_t *l = &g_lanes[i];
        if (l->fd < 0) continue;
        lane_flush(l);
        if (l->fd < 0) continue;
        FD_SET(l->fd, rd);
        if (l->fd > *maxfd) *maxfd = l->fd;
    }
    if (g_listen_fd >= 0) { FD_SET(g_listen_fd, rd); if (g_listen_fd > *maxfd) *maxfd = g_listen_fd; }
    if (g_listen6_fd >= 0) { FD_SET(g_listen6_fd, rd); if (g_listen6_fd > *maxfd) *maxfd = g_listen6_fd; }
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        if (!g_streams[i].in_use || g_streams[i].local_fd < 0) continue;
        if (!g_streams[i].established) continue;   /* readable until OPEN_ACK: polling it would spin the CPU */
        /* back-pressure: read more only while the rung has room and the
         * unacknowledged frames still fit the resend ring */
        if (g_streams[i].resend_from != ZH_TUNNEL_NONE || g_streams[i].local_eof) continue;
        if (g_streams[i].tx.index - g_streams[i].acked + ZH_TUNNEL_BATCH > ZH_TUNNEL_RING_FRAMES) continue;
        if (!lane_has_room(g_streams[i].peer_ip, g_streams[i].stream_id)) continue;
        FD_SET(g_streams[i].local_fd, rd);
        if (g_streams[i].local_fd > *maxfd) *maxfd = g_streams[i].local_fd;
    }
}

void zh_tunnel_service(fd_set *rd) {
    if (!g_enabled) return;
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++) {
        tun_lane_t *l = &g_lanes[i];
        if (l->fd >= 0 && FD_ISSET(l->fd, rd)) { lane_read(l); lane_flush(l); }
    }
    if (g_listen_fd >= 0 && FD_ISSET(g_listen_fd, rd)) accept_local(g_listen_fd, 0);
    if (g_listen6_fd >= 0 && FD_ISSET(g_listen6_fd, rd)) accept_local(g_listen6_fd, 1);
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *s = &g_streams[i];
        if (!s->in_use || s->local_fd < 0 || !FD_ISSET(s->local_fd, rd)) continue;
        if (!s->established) continue;         /* home side: wait for OPEN_ACK before relaying */
        stream_pump_out(s);
    }
}

/* After select() reports EBADF: drop any stream whose socket is no longer open. */
void zh_tunnel_reap_bad_fds(void) {
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++)
        if (g_lanes[i].fd >= 0 && fcntl(g_lanes[i].fd, F_GETFD) < 0 && errno == EBADF) { g_lanes[i].fd = -1; lane_fail(&g_lanes[i], "bad fd"); }
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *s = &g_streams[i];
        if (s->in_use && s->local_fd >= 0 && fcntl(s->local_fd, F_GETFD) < 0 && errno == EBADF) {
            s->local_fd = -1;
            stream_close(s, 1);
        }
    }
}

void zh_tunnel_tick(time_t now) {
    if (!g_enabled) return;
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *s = &g_streams[i];
        if (s->in_use && now - s->last_activity > ZH_TUNNEL_IDLE_S) stream_close(s, 1);
    }
    for (int i = 0; i < PG_MAX; i++)
        if (g_pg[i].used && g_pg[i].npend > 0 && g_pg[i].stall_at && now - g_pg[i].stall_at >= PG_STALL_S) pg_fail(&g_pg[i]);
}
