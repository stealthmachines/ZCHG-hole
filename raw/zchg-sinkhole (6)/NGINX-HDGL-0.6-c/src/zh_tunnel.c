/*
 * zh_tunnel.c - Phase 6(a): socket/chunking integration. Carries real TCP
 * traffic to/from a "public host" cluster peer, hdgl-encoded in fixed
 * 256-byte blocks (HDGL_BLOCK_SIZE), riding the existing authenticated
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
 * Desync recovery rides hdgl_tunnel_recv_at()/send_resync()/apply_resync()
 * (see hdgl_tunnel.h) directly: a gap triggers one RESYNC_REQ to the peer
 * holding the missing plaintext in its own ring, which answers with
 * RESYNC_DATA - both new op codes below, no new mechanism underneath.
 *
 * Confidentiality note: like the rest of the ZCHG peer channel, this is
 * HMAC-authenticated, not encrypted - hdgl_delta's carrier/prediction
 * coding shapes and compresses the wire bytes, it does not cipher them
 * (see hdgl_delta.c's own header comment). That is an existing property
 * of "Phase 6 (rewritten, no Tor)", not something introduced here.
 *
 * Per-block framing: of each 256-byte logical block, byte[0] is the
 * real payload length L (1..255) and bytes[1..L] are the actual stream
 * bytes (the rest is unused padding) - this is what lets a fixed block
 * size carry a variable-length TCP stream.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_transport.h"
#include "hdgl_tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ZH_TUNNEL_MAX_STREAMS    64
#define ZH_TUNNEL_RING_BLOCKS    512        /* 128 KiB of dictionary history per direction per stream */
#define ZH_TUNNEL_RESYNC_MAX     16         /* blocks per RESYNC_DATA frame - stays well under the 8 KB front door read buffer */
#define ZH_TUNNEL_IDLE_S         600

enum { TUN_OP_OPEN = 1, TUN_OP_OPEN_ACK = 2, TUN_OP_CLOSE = 3, TUN_OP_DATA = 4, TUN_OP_RESYNC_REQ = 5, TUN_OP_RESYNC_DATA = 6 };

typedef struct __attribute__((packed)) {
    uint32_t stream_id;
    uint8_t  op;
    uint8_t  _pad[3];
    uint64_t arg;    /* DATA: this block's symbol_index. RESYNC_REQ: from_symbol. RESYNC_DATA: first_symbol. else: unused. */
} tun_hdr_t;

typedef struct {
    int           in_use;
    uint32_t      stream_id;
    uint32_t      peer_ip;         /* network order */
    int           local_fd;        /* accepted (home side) or dialed-out (public-host side) */
    int           established;     /* both tx/rx keyed - see OPEN/OPEN_ACK below */
    int           is_origin;       /* 1 = we accepted the local app connection and sent OPEN */
    hdgl_tunnel_t tx;               /* encodes local_fd's bytes into DATA frames we send */
    hdgl_tunnel_t rx;               /* decodes DATA frames from the peer into local_fd's bytes */
    time_t        last_activity;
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

static void stream_close(tun_stream_t *s, int notify_peer) {
    if (!s->in_use) return;
    if (notify_peer && ZH.srv) {
        zchg_frame_t f;
        memset(&f, 0, sizeof(f));
        f.header.version = zchg_FRAME_VERSION;
        f.header.type = zchg_FRAME_TUNNEL;
        f.header.source_ip = ZH.srv->local_ip;
        f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
        tun_hdr_t th; memset(&th, 0, sizeof(th)); th.stream_id = s->stream_id; th.op = TUN_OP_CLOSE;
        f.payload = (uint8_t *)&th; f.payload_len = sizeof(th); f.header.payload_len = sizeof(th);
        zchg_frame_t *resp = NULL;
        (void)zchg_client_send_frame(ZH.srv, s->peer_ip, 0, &f, &resp, NULL);
        if (resp) { if (resp->payload) free(resp->payload); free(resp); }
    }
    if (s->local_fd >= 0) close(s->local_fd);
    hdgl_tunnel_free(&s->tx);
    hdgl_tunnel_free(&s->rx);
    memset(s, 0, sizeof(*s));
    s->local_fd = -1;
}

static int send_tunnel_frame(uint32_t peer_ip, const tun_hdr_t *hdr, const uint8_t *extra, size_t extra_len) {
    if (!ZH.srv) return -1;
    uint8_t payload[sizeof(tun_hdr_t) + ZH_TUNNEL_RESYNC_MAX * HDGL_BLOCK_SIZE];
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

static void stream_pump_out(tun_stream_t *s) {
    uint8_t rbuf[4096];
    ssize_t n = read(s->local_fd, rbuf, sizeof(rbuf));
    if (n == 0) { stream_close(s, 1); return; }                 /* local side hung up */
    if (n < 0) { if (errno != EAGAIN && errno != EWOULDBLOCK) stream_close(s, 1); return; }

    for (ssize_t off = 0; off < n; ) {
        size_t chunk = (size_t)(n - off); if (chunk > 255) chunk = 255;
        uint8_t plain[HDGL_BLOCK_SIZE];
        memset(plain, 0, sizeof(plain));
        plain[0] = (uint8_t)chunk;
        memcpy(plain + 1, rbuf + off, chunk);

        uint8_t wire[2 + HDGL_BLOCK_SIZE];
        size_t atom_idx;
        size_t wlen = hdgl_tunnel_send(&s->tx, plain, wire, sizeof(wire), &atom_idx);
        if (wlen == 0) break;                                    /* shouldn't happen at this fixed size, but fail safe */

        tun_hdr_t th; memset(&th, 0, sizeof(th));
        th.stream_id = s->stream_id; th.op = TUN_OP_DATA; th.arg = s->tx.next_symbol - 1;
        send_tunnel_frame(s->peer_ip, &th, wire, wlen);

        off += (ssize_t)chunk;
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

    switch (th.op) {
    case TUN_OP_OPEN: {
        char dest[128];
        size_t dl = extra_len < sizeof(dest) - 1 ? extra_len : sizeof(dest) - 1;
        memcpy(dest, extra, dl); dest[dl] = '\0';

        tun_stream_t *s = stream_alloc();
        if (!s) return -1;
        zh_addr_t da; uint16_t dport;
        if (zh_hostport_parse(dest, &da, &dport, 0) != 0 || da.fam != 4 || dport == 0) {
            tun_hdr_t ch; memset(&ch, 0, sizeof(ch)); ch.stream_id = th.stream_id; ch.op = TUN_OP_CLOSE;
            send_tunnel_frame(peer_ip, &ch, NULL, 0);
            return -1;
        }
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        struct sockaddr_in a; memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET; a.sin_port = htons(dport);
        memcpy(&a.sin_addr, da.b, 4);
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0 && errno != EINPROGRESS) {
            close(fd);
            tun_hdr_t ch; memset(&ch, 0, sizeof(ch)); ch.stream_id = th.stream_id; ch.op = TUN_OP_CLOSE;
            send_tunnel_frame(peer_ip, &ch, NULL, 0);
            return -1;
        }

        memset(s, 0, sizeof(*s));
        s->in_use = 1; s->stream_id = th.stream_id; s->peer_ip = peer_ip; s->local_fd = fd; s->is_origin = 0;
        uint64_t peer_tx_nonce = rand_nonce();                   /* our tx, their rx */
        hdgl_tunnel_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, peer_tx_nonce, ZH_TUNNEL_RING_BLOCKS);
        hdgl_tunnel_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* origin's tx nonce */, ZH_TUNNEL_RING_BLOCKS);
        s->established = 1;
        s->last_activity = time(NULL);

        tun_hdr_t ah; memset(&ah, 0, sizeof(ah)); ah.stream_id = th.stream_id; ah.op = TUN_OP_OPEN_ACK; ah.arg = peer_tx_nonce;
        send_tunnel_frame(peer_ip, &ah, NULL, 0);
        return 0;
    }
    case TUN_OP_OPEN_ACK: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || s->established) return -1;                     /* unknown/duplicate - ignore, safe */
        hdgl_tunnel_init(&s->rx, ZH.srv->cluster_secret, ZH.srv->secret_len, th.arg /* peer's tx nonce */, ZH_TUNNEL_RING_BLOCKS);
        s->established = 1;
        s->last_activity = time(NULL);
        return 0;
    }
    case TUN_OP_CLOSE: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (s) stream_close(s, 0);
        return 0;
    }
    case TUN_OP_DATA: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || !s->established) return -1;
        uint8_t plain[HDGL_BLOCK_SIZE];
        uint64_t resync_from = 0;
        int rc = hdgl_tunnel_recv_at(&s->rx, th.arg, extra, extra_len, plain, &resync_from);
        if (rc == 0) {
            uint8_t len = plain[0];
            if (len > 0) { ssize_t wr = write(s->local_fd, plain + 1, len); (void)wr; }
            s->last_activity = time(NULL);
        } else if (rc == 1) {
            tun_hdr_t rh; memset(&rh, 0, sizeof(rh)); rh.stream_id = s->stream_id; rh.op = TUN_OP_RESYNC_REQ; rh.arg = resync_from;
            send_tunnel_frame(peer_ip, &rh, NULL, 0);
        }
        return 0;
    }
    case TUN_OP_RESYNC_REQ: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || !s->established) return -1;
        uint8_t blocks[ZH_TUNNEL_RESYNC_MAX * HDGL_BLOCK_SIZE];
        uint64_t first_symbol = 0;
        int n = hdgl_tunnel_send_resync(&s->tx, th.arg, blocks, ZH_TUNNEL_RESYNC_MAX, &first_symbol);
        if (n > 0) {
            tun_hdr_t rh; memset(&rh, 0, sizeof(rh)); rh.stream_id = s->stream_id; rh.op = TUN_OP_RESYNC_DATA; rh.arg = first_symbol;
            send_tunnel_frame(peer_ip, &rh, blocks, (size_t)n * HDGL_BLOCK_SIZE);
        }
        return 0;
    }
    case TUN_OP_RESYNC_DATA: {
        tun_stream_t *s = stream_find(peer_ip, th.stream_id);
        if (!s || !s->established) return -1;
        int n_blocks = (int)(extra_len / HDGL_BLOCK_SIZE);
        if (n_blocks <= 0) return -1;
        if (hdgl_tunnel_apply_resync(&s->rx, th.arg, extra, n_blocks) == 0) {
            for (int i = 0; i < n_blocks; i++) {
                const uint8_t *blk = extra + (size_t)i * HDGL_BLOCK_SIZE;
                uint8_t len = blk[0];
                if (len > 0) { ssize_t wr = write(s->local_fd, blk + 1, len); (void)wr; }
            }
            s->last_activity = time(NULL);
        }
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
        hdgl_tunnel_init(&s->tx, ZH.srv->cluster_secret, ZH.srv->secret_len, our_tx_nonce, ZH_TUNNEL_RING_BLOCKS);
        /* s->rx is initialized once OPEN_ACK brings back the peer's own tx nonce - see TUN_OP_OPEN_ACK above */
        s->established = 0;
        s->last_activity = time(NULL);

        tun_hdr_t oh; memset(&oh, 0, sizeof(oh)); oh.stream_id = s->stream_id; oh.op = TUN_OP_OPEN; oh.arg = our_tx_nonce;
        send_tunnel_frame(g_peer_ip, &oh, (const uint8_t *)g_dest, strlen(g_dest));
    }
}

/* ---- lifecycle ------------------------------------------------------------ */

int zh_tunnel_init(void) {
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) g_streams[i].local_fd = -1;
    g_enabled = atoi(envs("ZH_TUNNEL", "0")) != 0;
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

void zh_tunnel_fill_fds(fd_set *rd, int *maxfd) {
    if (!g_enabled) return;
    if (g_listen_fd >= 0) { FD_SET(g_listen_fd, rd); if (g_listen_fd > *maxfd) *maxfd = g_listen_fd; }
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        if (!g_streams[i].in_use || g_streams[i].local_fd < 0) continue;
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

void zh_tunnel_tick(time_t now) {
    if (!g_enabled) return;
    for (int i = 0; i < ZH_TUNNEL_MAX_STREAMS; i++) {
        tun_stream_t *s = &g_streams[i];
        if (s->in_use && now - s->last_activity > ZH_TUNNEL_IDLE_S) stream_close(s, 1);
    }
}
