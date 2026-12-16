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

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ZH_TUNNEL_MAX_STREAMS    64
#define ZH_TUNNEL_RING_FRAMES    512        /* sent frames kept for resend: 128 KiB per stream */
#define ZH_TUNNEL_BATCH          24         /* 256-byte wire frames per DATA request: 6 KiB, under the 8 KB front door read buffer */
#define ZH_TUNNEL_RESYNC_MAX     ZH_TUNNEL_BATCH
#define ZH_TUNNEL_IDLE_S         600

enum { TUN_OP_OPEN = 1, TUN_OP_OPEN_ACK = 2, TUN_OP_CLOSE = 3, TUN_OP_DATA = 4, TUN_OP_RESYNC_REQ = 5, TUN_OP_RESYNC_DATA = 6 };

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
    time_t        last_activity;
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
    memset(s, 0, sizeof(*s));
    s->local_fd = -1;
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
    uint8_t rbuf[ZH_TUNNEL_BATCH * HDGL_WIRE_DATA_MAX];
    ssize_t n = read(s->local_fd, rbuf, sizeof(rbuf));
    if (n == 0) { if (g_debug) fprintf(stderr, "[ZH] tunnel: stream %u local EOF after %llu frames\n", s->stream_id, (unsigned long long)s->tx.index); stream_close(s, 1); return; }
    if (n < 0) { if (errno != EAGAIN && errno != EWOULDBLOCK) stream_close(s, 1); return; }
    if (!s->sent && !(s->sent = malloc((size_t)ZH_TUNNEL_RING_FRAMES * HDGL_WIRE_FRAME))) { stream_close(s, 1); return; }

    /* One DATA request carries up to ZH_TUNNEL_BATCH sealed frames: one
     * round trip per ~6 KiB instead of one per 255 bytes. */
    uint64_t first = s->tx.index;
    uint8_t frames[ZH_TUNNEL_BATCH * HDGL_WIRE_FRAME];
    size_t nf = 0;
    for (ssize_t off = 0; off < n && nf < ZH_TUNNEL_BATCH; nf++) {
        uint8_t *f = frames + nf * HDGL_WIRE_FRAME;
        uint64_t idx = s->tx.index;
        off += (ssize_t)hdgl_wire_seal(&s->tx, rbuf + off, (size_t)(n - off), f);
        memcpy(s->sent + (idx % ZH_TUNNEL_RING_FRAMES) * HDGL_WIRE_FRAME, f, HDGL_WIRE_FRAME);
    }
    tun_hdr_t th; memset(&th, 0, sizeof(th));
    th.stream_id = s->stream_id; th.op = TUN_OP_DATA; th.arg = first;
    int rc = send_tunnel_frame(s->peer_ip, &th, frames, nf * HDGL_WIRE_FRAME);
    if (g_debug) fprintf(stderr, "[ZH] tunnel: DATA stream %u read %zd frames %zu rc=%d\n", s->stream_id, n, nf, rc);
    s->last_activity = time(NULL);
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
        if (len > 0 && write_all(s->local_fd, data, (size_t)len) != 0) { stream_close(s, 1); return; }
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
        uint64_t peer_tx_nonce = rand_nonce();                   /* our tx, their rx */
        hdgl_wire_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, peer_tx_nonce);
        hdgl_wire_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* origin's tx nonce */);
        s->established = 1;
        s->last_activity = time(NULL);

        queue_ctl(peer_ip, th.stream_id, TUN_OP_OPEN_ACK, peer_tx_nonce);
        return 0;
    }
    case TUN_OP_OPEN_ACK: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || s->established) return -1;                     /* unknown/duplicate - ignore, safe */
        hdgl_wire_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* peer's tx nonce */);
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
        /* s->rx is initialized once OPEN_ACK brings back the peer's own tx nonce - see TUN_OP_OPEN_ACK above */
        s->established = 0;
        s->last_activity = time(NULL);

        tun_hdr_t oh; memset(&oh, 0, sizeof(oh)); oh.stream_id = s->stream_id; oh.op = TUN_OP_OPEN; oh.arg = our_tx_nonce;
        (void)send_tunnel_frame(g_peer_ip, &oh, (const uint8_t *)g_dest, strlen(g_dest));   /* rc is not a delivery signal; a lost OPEN ages out via ZH_TUNNEL_IDLE_S */
    }
}

/* ---- lifecycle ------------------------------------------------------------ */

int zh_tunnel_init(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) g_streams[i].local_fd = -1;
    g_enabled = atoi(envs("ZH_TUNNEL", "0")) != 0;
    g_debug = atoi(envs("ZH_TUNNEL_DEBUG", "0")) != 0;
    if (!g_enabled) return 0;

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
            send_tunnel_frame(c.peer_ip, &h, frames, nf * HDGL_WIRE_FRAME);
        } else {
            int rc = send_tunnel_frame(c.peer_ip, &h, NULL, 0);
            if (g_debug) fprintf(stderr, "[ZH] tunnel: tx op %u stream %u rc=%d errno=%d\n", c.op, c.stream_id, rc, errno);
        }
    }
}

void zh_tunnel_fill_fds(fd_set *rd, int *maxfd) {
    if (!g_enabled) return;
    flush_ctl();
    if (g_listen_fd >= 0) { FD_SET(g_listen_fd, rd); if (g_listen_fd > *maxfd) *maxfd = g_listen_fd; }
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        if (!g_streams[i].in_use || g_streams[i].local_fd < 0) continue;
        if (!g_streams[i].established) continue;   /* readable until OPEN_ACK: polling it would spin the CPU */
        FD_SET(g_streams[i].local_fd, rd);
        if (g_streams[i].local_fd > *maxfd) *maxfd = g_streams[i].local_fd;
    }
}

void zh_tunnel_service(fd_set *rd) {
    if (!g_enabled) return;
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
