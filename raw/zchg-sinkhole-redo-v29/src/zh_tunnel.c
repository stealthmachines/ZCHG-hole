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

#define ZH_TUNNEL_MAX_STREAMS    64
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
       TUN_OP_POLL = 7 /* from a peer behind NAT: "send me what you have" - the answer carries it */ };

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
static uint32_t  g_peer_ip;         /* ZH_TUNNEL_PEER, network order - home side only */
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
static int stream_libraries(tun_stream_t *s, int tx, int rx) {
    if (tx && !s->gtx && !(s->gtx = gen_new())) return -1;
    if (rx && !s->grx && (!(s->grx = gen_new()) || !(s->gacc = malloc(GEN_REC_MAX + 16)))) return -1;
    return 0;
}
static size_t gen_encode(dna_t *g, const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    uint16_t sym[HDGL_STEP_BLOCK + 8]; size_t used = 0, o = 0;
    if (n == 0 || n > HDGL_STEP_BLOCK) return 0;
    int m = dna_encode(g, in, n, sym, (int)n + 2, &used);
    if (used != n) { dna_rollback(g); return 0; }
    size_t packed = ((size_t)m * 9 + 7) / 8; int raw = packed >= n; size_t cnt = raw ? n : (size_t)m, body = raw ? n : packed;
    size_t v = cnt << 1 | (size_t)raw; uint8_t hd[4]; size_t hl = 0; do { uint8_t c = v & 0x7F; v >>= 7; hd[hl++] = (uint8_t)(c | (v ? 0x80 : 0)); } while (v);
    if (cap < hl + body) { dna_rollback(g); return 0; }
    memcpy(out, hd, hl); o = hl;
    if (raw) memcpy(out + o, in, n);
    else { memset(out + o, 0, body); for (int i = 0; i < m; i++) for (int b = 0; b < 9; b++) if (sym[i] >> b & 1) { size_t bit = (size_t)i * 9 + (size_t)b; out[o + bit / 8] |= (uint8_t)(1u << (bit % 8)); } }
    dna_commit(g); return o + body;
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

static int outbox_room(uint32_t ip) {
    tun_outbox_t *o = outbox_for(ip);
    return o && o->len + 8 * 1024 <= ZH_TUNNEL_OUTBOX;
}

size_t zh_tunnel_take_reply(const zchg_frame_t *frame, uint8_t *out, size_t cap) {
    if (!g_enabled || !frame || !frame->payload || frame->payload_len < sizeof(tun_hdr_t)) return 0;
    tun_hdr_t th; memcpy(&th, frame->payload, sizeof(th));
    if (th.op != TUN_OP_POLL) return 0;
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
                f.header.type == zchg_FRAME_TUNNEL)
                zh_tunnel_handle_frame(&f);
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
        size_t w = gen_encode(s->gtx, rbuf, (size_t)n, stage + staged, sizeof(stage) - staged);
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
        if (tunnel_send(s->peer_ip, &th, frames, nf * HDGL_WIRE_FRAME, (uint32_t)nf) != 0 &&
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
        if (idx < s->rx.index) continue;                               /* repeat */
        if (idx > s->rx.index) { ask_resync(s, peer_ip); return; }     /* gap */
        uint8_t data[HDGL_WIRE_PAYLOAD];
        int len = hdgl_wire_open(&s->rx, frames + i * HDGL_WIRE_FRAME, data);
        if (len == -2) continue;
        if (len < 0) { ask_resync(s, peer_ip); return; }                /* does not authenticate */
        if (len > 0) {
            static uint8_t plain[HDGL_STEP_BLOCK * (HDGL_WIRE_PAYLOAD / 4 + 2)];
            long k = gen_decode(s, data, (size_t)len, plain, sizeof(plain));
            if (k < 0) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u STEP decode failed\n", s->stream_id); stream_close(s, 1); return; }
            if (k > 0 && write_all(s->local_fd, plain, (size_t)k) != 0) { stream_close(s, 1); return; }
        }
    }
    s->last_activity = time(NULL);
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

        tun_stream_t *s = stream_alloc();
        if (!s) return -1;
        zh_addr_t da; uint16_t dport;
        if (zh_hostport_parse(dest, &da, &dport, 0) != 0 || da.fam != 4 || dport == 0) {
            queue_ctl(peer_ip, th.stream_id, TUN_OP_CLOSE, 0);
            return -1;
        }
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        struct sockaddr_in a; memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET; a.sin_port = htons(dport);
        memcpy(&a.sin_addr, da.b, 4);
        int crc = connect(fd, (struct sockaddr *)&a, sizeof(a));
        if (crc != 0 && errno == EINPROGRESS) {               /* wait for the dial: data may follow at once */
            struct pollfd pf = { .fd = fd, .events = POLLOUT };
            int soerr = 0; socklen_t sl = sizeof(soerr);
            if (poll(&pf, 1, 3000) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) crc = 0;
            else errno = soerr ? soerr : ETIMEDOUT;
        }
        if (crc != 0) {
            close(fd);
            queue_ctl(peer_ip, th.stream_id, TUN_OP_CLOSE, 0);
            return -1;
        }

        memset(s, 0, sizeof(*s));
        s->in_use = 1; s->stream_id = th.stream_id; s->peer_ip = peer_ip; s->local_fd = fd; s->is_origin = 0;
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
        if (!s || !s->established) return -1;
        stream_take_frames(s, peer_ip, th.arg, extra, extra_len / HDGL_WIRE_FRAME);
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

static void accept_local(void) {
    for (;;) {
        int fd = accept4(g_listen_fd, NULL, NULL, SOCK_NONBLOCK);
        if (fd < 0) return;
        tun_stream_t *s = stream_alloc();
        if (!s) { close(fd); continue; }

        memset(s, 0, sizeof(*s));
        s->in_use = 1; s->stream_id = g_next_stream_id++; s->peer_ip = g_peer_ip; s->local_fd = fd; s->is_origin = 1;
        uint64_t our_tx_nonce = rand_nonce();
        hdgl_wire_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, our_tx_nonce);
        if (stream_libraries(s, 1, 0) != 0) { stream_close(s, 0); continue; }
        /* s->rx is initialized once OPEN_ACK brings back the peer's own tx nonce - see TUN_OP_OPEN_ACK above */
        s->established = 0;
        s->last_activity = time(NULL);

        tun_hdr_t oh; memset(&oh, 0, sizeof(oh)); oh.stream_id = s->stream_id; oh.op = TUN_OP_OPEN; oh.arg = our_tx_nonce;
        s->resend_from = ZH_TUNNEL_NONE;
        (void)tunnel_send(g_peer_ip, &oh, (const uint8_t *)g_dest, strlen(g_dest), 0);   /* a lost OPEN is sent again if its rung fails, else ages out via ZH_TUNNEL_IDLE_S */
    }
}

/* ---- lifecycle ------------------------------------------------------------ */

int zh_tunnel_init(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) g_streams[i].local_fd = -1;
    for (size_t i = 0; i < sizeof(g_lanes) / sizeof(g_lanes[0]); i++) g_lanes[i].fd = -1;
    g_enabled = atoi(envs("ZH_TUNNEL", "0")) != 0;
    g_debug = atoi(envs("ZH_TUNNEL_DEBUG", "0")) != 0;
    if (!g_enabled) return 0;
    {
        char list[512]; snprintf(list, sizeof(list), "%s", envs("ZH_TUNNEL_NAT_PEERS", ""));
        for (char *t = strtok(list, ", "); t && g_nat_n < ZH_TUNNEL_NAT_MAX; t = strtok(NULL, ", ")) {
            struct in_addr a;
            if (inet_pton(AF_INET, t, &a) == 1) g_nat[g_nat_n++] = a.s_addr;
            else fprintf(stderr, "[ZH] bad ZH_TUNNEL_NAT_PEERS entry '%s'\n", t);
        }
        g_pull = atoi(envs("ZH_TUNNEL_PULL", "0")) != 0;
        if (g_nat_n) fprintf(stderr, "[ZH] tunnel: %d peer(s) behind NAT: they dial in and poll\n", g_nat_n);
        if (g_pull) fprintf(stderr, "[ZH] tunnel: behind NAT: polling the tunnel peer for its frames\n");
    }

    const char *listen_s = getenv("ZH_TUNNEL_LISTEN");
    const char *peer_s = getenv("ZH_TUNNEL_PEER");
    const char *dest_s = getenv("ZH_TUNNEL_DEST");

    if (listen_s && *listen_s) {
        if (!peer_s || !*peer_s || !dest_s || !*dest_s) {
            fprintf(stderr, "[ZH] ZH_TUNNEL_LISTEN needs ZH_TUNNEL_PEER and ZH_TUNNEL_DEST too\n");
            return -1;
        }
        zh_addr_t la; uint16_t lport;
        if (zh_hostport_parse(listen_s, &la, &lport, 0) != 0 || la.fam != 4 || lport == 0) {
            fprintf(stderr, "[ZH] bad ZH_TUNNEL_LISTEN '%s'\n", listen_s); return -1;
        }
        struct in_addr pa;
        if (inet_pton(AF_INET, peer_s, &pa) != 1) { fprintf(stderr, "[ZH] bad ZH_TUNNEL_PEER '%s'\n", peer_s); return -1; }
        g_peer_ip = pa.s_addr;
        snprintf(g_dest, sizeof(g_dest), "%s", dest_s);

        g_listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (g_listen_fd < 0) { perror("[ZH] tunnel listen socket"); return -1; }
        int one = 1;
        setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET; sa.sin_port = htons(lport);
        memcpy(&sa.sin_addr, la.b, 4);
        if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(g_listen_fd, 16) != 0) {
            fprintf(stderr, "[ZH] tunnel listen bind/listen failed: %s\n", strerror(errno));
            close(g_listen_fd); g_listen_fd = -1;
            return -1;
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
            int rc = tunnel_send(c.peer_ip, &h, (const uint8_t *)g_dest, strlen(g_dest), 0);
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
    if (g_listen_fd >= 0 && FD_ISSET(g_listen_fd, rd)) accept_local();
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
}
