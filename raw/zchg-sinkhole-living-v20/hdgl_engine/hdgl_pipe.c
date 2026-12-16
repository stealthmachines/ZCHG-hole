/*
 * hdgl_pipe - a two-way analog pipe between home and a public host.
 *
 *   hdgl_pipe home <vps-ip:port> [--listen 127.0.0.1:1080] [options]
 *   hdgl_pipe vps  <bind-ip:port>                          [options]
 *   options: --library <cache> --learn <prefix> --pace <ticks/s>
 *
 * The home end is a SOCKS5 proxy for a local browser. Every connection is
 * multiplexed into one byte stream each way; the bytes set the levels of
 * analog ladder ticks (hdgl_carrier, ladder_codec), and those ticks ride the
 * living analog library (hdgl_traffic) on the compact wire. The public host
 * reads the levels back, dials out, and sends the replies home the same way.
 * Names are resolved at the public host, so DNS rides the pipe too.
 *
 * Each direction grows its own traffic library, identical at both ends:
 * <prefix>.up and <prefix>.down. They are saved when the home end stops
 * (Ctrl-C) once both directions have been applied in full, and checked by
 * genome64 when the next session starts.
 *
 * UDP messages, by first byte:
 *   'd' + compact datagram            'A' + u64 ticks applied
 *   'N' + u64 starts to send again    'P'/'Q' + f64 pilot and echo
 *   'H'/'h' + u64 nonce + u64 genome  'X'/'x' + u64 ticks sent (stop, save)
 *
 * Byte stream frames: op(1) sid(2) len(2) data; op 0 is one byte of padding.
 */
#define _GNU_SOURCE
#include "hdgl_stream.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAXS      1024
#define WINDOW    32768                 /* ticks in flight */
#define FRAME_MAX 4096
#define NDG       (HDGL_RING / HDGL_BATCH)
#define TXQ_MAX   (256 * 1024)

enum { OP_NOP, OP_OPEN, OP_DATA, OP_CLOSE, OP_OPENED, OP_FAIL };
enum { S_FREE, S_GREET, S_REQ, S_WAIT, S_CONNECTING, S_OPEN, S_HALF, S_DRAIN };

typedef struct { uint8_t *p; size_t off, n, cap; } buf_t;

static size_t buf_len(const buf_t *b) { return b->n - b->off; }
static void buf_put(buf_t *b, const void *d, size_t n) {
    if (b->off == b->n) b->off = b->n = 0;
    if (b->n + n > b->cap) {
        if (b->off) { memmove(b->p, b->p + b->off, b->n - b->off); b->n -= b->off; b->off = 0; }
        if (b->n + n > b->cap) {
            size_t c = b->cap ? b->cap : 4096;
            while (c < b->n + n) c *= 2;
            b->p = realloc(b->p, c); b->cap = c;
            if (!b->p) { perror("realloc"); exit(1); }
        }
    }
    memcpy(b->p + b->n, d, n); b->n += n;
}

typedef struct {
    int fd, state;
    buf_t out;                          /* from the pipe, to be written to the socket */
    uint8_t in[600]; size_t nin;        /* SOCKS request */
} stream_t;

static struct {
    bool home;
    int udp, lst;
    struct sockaddr_in peer;
    bool have_peer, joined;
    uint64_t nonce, genome;
    const hdgl_library_t *lib;
    const char *learn;
    hdgl_encoder_t enc;
    hdgl_decoder_t dec;
    bool live;
    hdgl_item_t *ring;
    int64_t encoded, acked;
    double *last_at, last_progress, srtt, min_rtt;
    hdgl_item_t batch[HDGL_BATCH]; int nb;
    buf_t txq;
    double pace, tokens, last_fill;
    /* byte-stream parser */
    uint8_t hdr[5]; int nh; bool in_data;
    uint8_t data[FRAME_MAX]; int nd, op, sid, len;
    stream_t s[MAXS];
    int next_sid;
    /* the far end's sent count when stopping */
    int64_t far_sent;
    bool saved;
    /* stats */
    uint64_t pay_tx, pay_rx, mux_tx, wire_tx, wire_rx, ticks_tx, ticks_rx, resent;
} L;

static volatile sig_atomic_t quitting;
static void on_tick(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]);
static void on_sig(int s) { (void)s; quitting = 1; }

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}
static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint64_t get_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void udp_send(const void *b, size_t n) {
    if (!L.have_peer) return;
    for (int tries = 0; tries < 100; tries++) {
        if (sendto(L.udp, b, n, 0, (const struct sockaddr *)&L.peer, sizeof L.peer) >= 0) { L.wire_tx += n + 28; return; }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS && errno != EINTR) return;
        struct pollfd p = { L.udp, POLLOUT, 0 };
        poll(&p, 1, 1);
    }
}

static void frame(int op, int sid, const void *d, size_t n) {
    uint8_t h[5] = { (uint8_t)op, (uint8_t)sid, (uint8_t)(sid >> 8), (uint8_t)n, (uint8_t)(n >> 8) };
    buf_put(&L.txq, h, 5);
    if (n) buf_put(&L.txq, d, n);
}

/* ------------------------------------------------------------- the link */

static int session_open(void) {
    char up[512], down[512];
    snprintf(up, sizeof up, "%s.up", L.learn);
    snprintf(down, sizeof down, "%s.down", L.learn);
    hdgl_wire_compact = true;
    hdgl_learn = true;
    hdgl_learn_path = L.home ? up : down;
    if (hdgl_encoder_init(&L.enc, L.lib) != 0) return -1;
    hdgl_learn_path = L.home ? down : up;
    if (hdgl_decoder_init(&L.dec, L.lib, on_tick, NULL) != 0) return -1;
    hdgl_learn_path = NULL;
    uint64_t gu = hdgl_session_genome(L.lib, L.home ? &L.enc.traffic : &L.dec.traffic);
    uint64_t gd = hdgl_session_genome(L.lib, L.home ? &L.dec.traffic : &L.enc.traffic);
    L.genome = gu * 3 ^ gd;
    L.encoded = L.acked = 0;
    L.nb = 0;
    L.txq.off = L.txq.n = 0;
    L.nh = 0; L.in_data = false;
    memset(L.last_at, 0, NDG * sizeof(double));
    L.far_sent = -1;
    L.saved = false;
    L.live = true;
    return 0;
}

static void stream_free(int i) {
    stream_t *s = &L.s[i];
    if (s->fd >= 0) close(s->fd);
    s->fd = -1; s->state = S_FREE; s->nin = 0;
    s->out.off = s->out.n = 0;
}

static void session_close(void) {
    if (!L.live) return;
    for (int i = 0; i < MAXS; i++) if (L.s[i].state != S_FREE) stream_free(i);
    hdgl_encoder_free(&L.enc);
    hdgl_decoder_free(&L.dec);
    L.live = false;
}

static void save_libraries(void) {
    char up[512], down[512];
    snprintf(up, sizeof up, "%s.up", L.learn);
    snprintf(down, sizeof down, "%s.down", L.learn);
    int a = hdgl_traffic_save(&L.enc.traffic, L.home ? up : down);
    int b = hdgl_traffic_save(&L.dec.traffic, L.home ? down : up);
    fprintf(stderr, "%s: traffic libraries %s (%u + %u ticks)\n", L.home ? "home" : "vps",
            a || b ? "NOT saved" : "saved", L.enc.traffic.count, L.dec.traffic.count);
    L.saved = !a && !b;
}

static void send_items(int64_t start, size_t n, bool first) {
    hdgl_item_t b[HDGL_BATCH];
    for (size_t i = 0; i < n; i++) b[i] = L.ring[(start + (int64_t)i) % HDGL_RING];
    uint8_t dg[1 + HDGL_DATAGRAM_MAX];
    dg[0] = 'd';
    size_t len = hdgl_pack_compact(&L.enc.clock, b, n, dg + 1, HDGL_DATAGRAM_MAX);
    static unsigned drop_every = 0, sends;
    if (!drop_every) { const char *e = getenv("PIPE_DROP"); drop_every = e ? (unsigned)atoi(e) : ~0u; }
    if (!(first && ++sends % drop_every == 0)) udp_send(dg, len + 1);          /* a loss test */
    L.last_at[(size_t)(start / HDGL_BATCH) % NDG] = now();
    if (!first) L.resent += n;
}

static void send_from(int64_t start) {
    if (start < L.acked) start = L.acked;
    if (start >= L.encoded || start < L.encoded - HDGL_RING + HDGL_BATCH) return;
    double t = now();
    if (t - L.last_at[(size_t)(start / HDGL_BATCH) % NDG] < 1.2 * L.srtt + 0.005) return;
    int64_t n = L.encoded - start;
    send_items(start, (size_t)(n < HDGL_BATCH ? n : HDGL_BATCH), false);
}

static void flush_batch(void) {
    if (!L.nb) return;
    send_items(L.batch[0].k, (size_t)L.nb, true);
    L.nb = 0;
}

/* bytes waiting in txq -> ticks -> datagrams, within the window and pace */
static void pump(bool idle) {
    double t = now();
    L.tokens += (t - L.last_fill) * L.pace;
    if (L.tokens > 4096) L.tokens = 4096;
    L.last_fill = t;
    while (L.encoded - L.acked < WINDOW && L.tokens >= 1) {
        size_t have = buf_len(&L.txq);
        if (have == 0 || (have < HDGL_WORD && !idle)) break;
        uint8_t w[HDGL_WORD] = { 0 }, tick[HDGL_TICK_BYTES];
        size_t n = have < HDGL_WORD ? have : HDGL_WORD;          /* a short last word: op 0 pads */
        memcpy(w, L.txq.p + L.txq.off, n);
        L.txq.off += n;
        L.mux_tx += n;
        hdgl_carrier_tick(w, tick);                                /* the bytes set analog levels */
        hdgl_item_t *it = &L.batch[L.nb++];
        hdgl_encode(&L.enc, tick, it);
        L.ring[it->k % HDGL_RING] = *it;
        L.encoded++; L.ticks_tx++;
        L.tokens -= 1;
        if (L.nb == HDGL_BATCH) flush_batch();
    }
    if (idle || L.encoded - L.acked >= WINDOW || L.tokens < 1) flush_batch();
}

/* ------------------------------------------------------- the byte stream */

static void socks_reply(stream_t *s, uint8_t code) {
    uint8_t r[10] = { 5, code, 0, 1, 0, 0, 0, 0, 0, 0 };
    if (write(s->fd, r, sizeof r) < 0) { /* the browser went away */ }
}

static void vps_open(int sid, const char *target) {
    stream_t *s = &L.s[sid];
    if (s->state != S_FREE) stream_free(sid);
    char host[300];
    snprintf(host, sizeof host, "%s", target);
    char *colon = strrchr(host, ':');
    if (!colon) { frame(OP_FAIL, sid, NULL, 0); return; }
    *colon = 0;
    char *h = host;
    if (*h == '[') { h++; char *e = strchr(h, ']'); if (e) *e = 0; }
    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(h, colon + 1, &hints, &res) != 0 || !res) { frame(OP_FAIL, sid, NULL, 0); return; }
    int fd = socket(res->ai_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    int r = fd < 0 ? -1 : connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (fd < 0 || (r < 0 && errno != EINPROGRESS)) {
        if (fd >= 0) close(fd);
        frame(OP_FAIL, sid, NULL, 0);
        return;
    }
    s->fd = fd;
    s->state = r == 0 ? S_OPEN : S_CONNECTING;
    if (r == 0) frame(OP_OPENED, sid, NULL, 0);
}

static void dispatch(int op, int sid, const uint8_t *d, int len) {
    if (getenv("PIPE_DEBUG")) fprintf(stderr, "%s: frame op %d sid %d len %d state %d\n", L.home ? "home" : "vps", op, sid, len,
                                      sid > 0 && sid < MAXS ? L.s[sid].state : -1);
    if (sid <= 0 || sid >= MAXS) return;
    stream_t *s = &L.s[sid];
    switch (op) {
    case OP_OPEN:
        if (!L.home) { char t[300]; int n = len < 299 ? len : 299; memcpy(t, d, (size_t)n); t[n] = 0; vps_open(sid, t); }
        break;
    case OP_OPENED:
        if (L.home && s->state == S_WAIT) { socks_reply(s, 0); s->state = S_OPEN; }
        break;
    case OP_FAIL:
        if (L.home && s->state == S_WAIT) { socks_reply(s, 5); stream_free(sid); }
        break;
    case OP_DATA:
        if (s->state == S_OPEN || s->state == S_CONNECTING) {
            buf_put(&s->out, d, (size_t)len);
            L.pay_rx += (uint64_t)len;
        }
        break;
    case OP_CLOSE:
        if (s->state == S_HALF) { stream_free(sid); break; }            /* both sides closed */
        if (s->state == S_FREE || s->state == S_DRAIN) break;
        if (!L.home) frame(OP_CLOSE, sid, NULL, 0);                      /* the public host confirms */
        if (buf_len(&s->out)) s->state = S_DRAIN; else stream_free(sid);
        break;
    }
}

static void parse_byte(uint8_t c) {
    if (!L.in_data) {
        if (L.nh == 0 && c == OP_NOP) return;
        L.hdr[L.nh++] = c;
        if (L.nh < 5) return;
        L.op = L.hdr[0]; L.sid = L.hdr[1] | L.hdr[2] << 8; L.len = L.hdr[3] | L.hdr[4] << 8;
        L.nh = 0;
        if (L.op > OP_FAIL || L.len > FRAME_MAX) { fprintf(stderr, "pipe: bad frame op %d len %d\n", L.op, L.len); return; }
        if (L.len == 0) { dispatch(L.op, L.sid, NULL, 0); return; }
        L.in_data = true; L.nd = 0;
        return;
    }
    L.data[L.nd++] = c;
    if (L.nd == L.len) { L.in_data = false; dispatch(L.op, L.sid, L.data, L.len); }
}

static void on_tick(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]) {
    (void)ctx;
    uint8_t w[HDGL_WORD];
    hdgl_carrier_read(tick, w);                                       /* the analog levels, read back */
    L.ticks_rx++;
    for (int i = 0; i < HDGL_WORD; i++) parse_byte(w[i]);
}

/* ---------------------------------------------------------- SOCKS (home) */

static void socks_feed(int i) {
    stream_t *s = &L.s[i];
    if (s->state == S_GREET) {
        if (s->nin < 2) return;
        if (s->in[0] != 5) { stream_free(i); return; }
        size_t need = 2 + s->in[1];
        if (s->nin < need) return;
        uint8_t r[2] = { 5, 0 };
        if (write(s->fd, r, 2) < 0) { stream_free(i); return; }
        memmove(s->in, s->in + need, s->nin - need); s->nin -= need;
        s->state = S_REQ;
    }
    if (s->state == S_REQ) {
        if (s->nin < 5) return;
        if (s->in[0] != 5 || s->in[1] != 1) { socks_reply(s, 7); stream_free(i); return; }
        char t[300];
        size_t need;
        if (s->in[3] == 1) {
            need = 10;
            if (s->nin < need) return;
            snprintf(t, sizeof t, "%u.%u.%u.%u:%u", s->in[4], s->in[5], s->in[6], s->in[7], s->in[8] << 8 | s->in[9]);
        } else if (s->in[3] == 3) {
            need = 7 + (size_t)s->in[4];
            if (s->nin < need) return;
            snprintf(t, sizeof t, "%.*s:%u", s->in[4], (char *)s->in + 5, s->in[5 + s->in[4]] << 8 | s->in[6 + s->in[4]]);
        } else if (s->in[3] == 4) {
            need = 22;
            if (s->nin < need) return;
            char a[64];
            inet_ntop(AF_INET6, s->in + 4, a, sizeof a);
            snprintf(t, sizeof t, "[%s]:%u", a, s->in[20] << 8 | s->in[21]);
        } else { socks_reply(s, 8); stream_free(i); return; }
        frame(OP_OPEN, i, t, strlen(t));
        s->state = S_WAIT;
        s->nin = 0;
    }
}

static void home_accept(void) {
    for (;;) {
        int fd = accept4(L.lst, NULL, NULL, SOCK_NONBLOCK);
        if (fd < 0) return;
        int i = 0;
        for (int tries = 0; tries < MAXS; tries++) {
            L.next_sid = L.next_sid % (MAXS - 1) + 1;
            if (L.s[L.next_sid].state == S_FREE) { i = L.next_sid; break; }
        }
        if (!i || !L.joined || quitting) { close(fd); continue; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        L.s[i].fd = fd; L.s[i].state = S_GREET; L.s[i].nin = 0;
    }
}

/* ---------------------------------------------------------------- UDP */

static void on_udp(const uint8_t *m, size_t r, const struct sockaddr_in *from) {
    L.wire_rx += r + 28;
    if (r == 17 && m[0] == 'H' && !L.home) {                          /* a session starts */
        uint64_t nonce = get_u64(m + 1);
        if (!L.live || nonce != L.nonce || from->sin_addr.s_addr != L.peer.sin_addr.s_addr ||
            from->sin_port != L.peer.sin_port) {
            session_close();
            if (session_open() != 0) { fprintf(stderr, "vps: cannot open a session\n"); exit(1); }
            L.nonce = nonce; L.peer = *from; L.have_peer = true; L.joined = true;
            L.pay_tx = L.pay_rx = L.mux_tx = L.wire_tx = L.wire_rx = L.ticks_tx = L.ticks_rx = L.resent = 0;
            fprintf(stderr, "vps: session %016llx from %s:%u\n", (unsigned long long)nonce,
                    inet_ntoa(from->sin_addr), ntohs(from->sin_port));
        }
        uint8_t h[17] = { 'h' };
        put_u64(h + 1, L.nonce); put_u64(h + 9, L.genome);
        udp_send(h, sizeof h);
        if (get_u64(m + 9) != L.genome) fprintf(stderr, "vps: genome64 differs from home's\n");
        return;
    }
    if (!L.have_peer || from->sin_addr.s_addr != L.peer.sin_addr.s_addr || from->sin_port != L.peer.sin_port) return;
    if (r == 17 && m[0] == 'h' && L.home && !L.joined) {
        if (get_u64(m + 1) != L.nonce) return;
        if (get_u64(m + 9) != L.genome) {
            fprintf(stderr, "home: the public host holds different traffic libraries (genome64 differs): stopped\n");
            exit(2);
        }
        L.joined = true;
        fprintf(stderr, "home: joined, genome64 %016llx\n", (unsigned long long)L.genome);
        return;
    }
    if (!L.live) return;
    if (m[0] == 'd' && r > 1) {
        extern int hdgl_refuse_line;
        if (!hdgl_decode(&L.dec, m + 1, r - 1) && getenv("PIPE_DEBUG"))
            fprintf(stderr, "%s: refused %zu B at line %d (next %lld)\n", L.home ? "home" : "vps", r - 1, hdgl_refuse_line,
                    (long long)L.dec.next_k);
    } else if (m[0] == 'A' && r == 9) {
        int64_t a = (int64_t)get_u64(m + 1);
        if (a > L.acked) { L.acked = a; L.last_progress = now(); }
    } else if (m[0] == 'N') {
        for (size_t o = 1; o + 8 <= r; o += 8) send_from((int64_t)get_u64(m + o));
    } else if (m[0] == 'P' && r == 9) {
        uint8_t q[9]; memcpy(q, m, 9); q[0] = 'Q';
        udp_send(q, 9);
    } else if (m[0] == 'Q' && r == 9) {
        double sent; memcpy(&sent, m + 1, 8);
        double rtt = now() - sent;
        if (rtt > 0 && rtt < 10) {
            if (L.min_rtt == 0 || rtt < L.min_rtt) L.min_rtt = rtt;
            L.srtt = 0.875 * L.srtt + 0.125 * rtt;
        }
    } else if (m[0] == 'X' && r == 9 && !L.home) {                   /* home is stopping */
        L.far_sent = (int64_t)get_u64(m + 1);
        if (L.dec.next_k == L.far_sent && L.acked == L.encoded && !buf_len(&L.txq) && !L.nb) {
            if (!L.saved) save_libraries();
            uint8_t x[9] = { 'x' };
            put_u64(x + 1, (uint64_t)L.encoded);
            udp_send(x, 9);
        }
    } else if (m[0] == 'x' && r == 9 && L.home) {
        L.far_sent = (int64_t)get_u64(m + 1);
    }
}

static void print_stats(void);
static void control(void) {
    static double last_ack, last_nack, last_ping, last_stats, last_hello, last_x;
    static int64_t acked_sent = -1;
    static int64_t lost[8192];
    double t = now();
    if (L.home && !L.joined && t - last_hello > 0.2) {
        uint8_t h[17] = { 'H' };
        put_u64(h + 1, L.nonce); put_u64(h + 9, L.genome);
        udp_send(h, sizeof h);
        last_hello = t;
    }
    if (!L.live || !L.joined) return;
    if ((L.dec.next_k != acked_sent && (t - last_ack > 0.002 || L.dec.next_k - acked_sent > 4096)) || t - last_ack > 0.1) {
        uint8_t a[9] = { 'A' };
        put_u64(a + 1, (uint64_t)L.dec.next_k);
        udp_send(a, 9);
        acked_sent = L.dec.next_k; last_ack = t;
    }
    if (L.dec.high_k >= L.dec.next_k && t - last_nack > 0.01) {
        size_t n = hdgl_decoder_missing(&L.dec, lost, 8192), m = 0;
        uint8_t msg[1 + 8 * 160] = { 'N' };
        int64_t last = -1;
        for (size_t i = 0; i < n && m < 160; i++) {
            int64_t start = lost[i] - lost[i] % HDGL_BATCH;
            if (start == last) continue;
            put_u64(msg + 1 + 8 * m++, (uint64_t)lost[i]);
            last = start;
        }
        if (m) udp_send(msg, 1 + 8 * m);
        last_nack = t;
    }
    /* the tail went missing: nothing acked for a while */
    if (L.acked < L.encoded && t - L.last_progress > 2 * L.srtt + 0.05) {
        for (int64_t k = L.acked, i = 0; k < L.encoded && i < 4; k += HDGL_BATCH, i++) send_from(k);
        L.last_progress = t;
    }
    if (t - last_ping > 0.1) {
        uint8_t p[9] = { 'P' };
        memcpy(p + 1, &t, 8);
        udp_send(p, 9);
        last_ping = t;
    }
    if (L.home && quitting && t - last_x > 0.1) {
        uint8_t x[9] = { 'X' };
        put_u64(x + 1, (uint64_t)L.encoded);
        udp_send(x, 9);
        last_x = t;
    }
    if (t - last_stats > 10) { print_stats(); last_stats = t; }
}

static void print_stats(void) {
    {
        int open = 0;
        for (int i = 0; i < MAXS; i++) open += L.s[i].state != S_FREE;
        const uint64_t *e = L.enc.learned;
        fprintf(stderr, "%s: sent %llu B carried in %llu ticks -> %llu wire B (%.2fx); received %llu B in %llu ticks, "
                        "%llu wire B (%.2fx); rtt %.0f ms; %d streams; resent %llu; analog: %llu follow, %llu known, "
                        "%llu moved, %llu structure, %llu new\n",
                L.home ? "home" : "vps", (unsigned long long)L.pay_tx, (unsigned long long)L.ticks_tx,
                (unsigned long long)L.wire_tx, L.pay_tx ? (double)L.wire_tx / (double)L.pay_tx : 0,
                (unsigned long long)L.pay_rx, (unsigned long long)L.ticks_rx, (unsigned long long)L.wire_rx,
                L.pay_rx ? (double)L.wire_rx / (double)L.pay_rx : 0, L.srtt * 1e3, open,
                (unsigned long long)L.resent, (unsigned long long)e[4], (unsigned long long)e[0],
                (unsigned long long)e[1], (unsigned long long)e[2], (unsigned long long)e[3]);
    }
}

/* --------------------------------------------------------------- main */

static bool parse_addr(const char *s, struct sockaddr_in *a) {
    char host[64];
    const char *c = strrchr(s, ':');
    if (!c || (size_t)(c - s) >= sizeof host) return false;
    memcpy(host, s, (size_t)(c - s)); host[c - s] = 0;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(c + 1));
    return inet_pton(AF_INET, host, &a->sin_addr) == 1;
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "home") && strcmp(argv[1], "vps"))) {
        fprintf(stderr, "usage: hdgl_pipe home <vps-ip:port> [--listen 127.0.0.1:1080] [--library <cache>] [--learn <prefix>] [--pace <ticks/s>]\n"
                        "       hdgl_pipe vps <bind-ip:port> [--library <cache>] [--learn <prefix>] [--pace <ticks/s>]\n");
        return 1;
    }
    L.home = !strcmp(argv[1], "home");
    const char *libpath = NULL, *listen_s = "127.0.0.1:1080";
    L.learn = L.home ? "pipe_home" : "pipe_vps";
    L.pace = 60000;
    for (int i = 3; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--library")) libpath = argv[i + 1];
        else if (!strcmp(argv[i], "--learn")) L.learn = argv[i + 1];
        else if (!strcmp(argv[i], "--pace")) L.pace = atof(argv[i + 1]);
        else if (!strcmp(argv[i], "--listen")) listen_s = argv[i + 1];
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    static hdgl_library_t lib;
    if ((libpath ? hdgl_library_load(&lib, libpath) : hdgl_library_builtin(&lib, 300)) != 0) {
        fprintf(stderr, "cannot load the library\n"); return 1;
    }
    L.lib = &lib;
    L.ring = malloc(HDGL_RING * sizeof *L.ring);
    L.last_at = calloc(NDG, sizeof(double));
    L.srtt = 0.1;
    for (int i = 0; i < MAXS; i++) L.s[i].fd = -1;
    struct sockaddr_in a;
    if (!parse_addr(argv[2], &a)) { fprintf(stderr, "bad address %s\n", argv[2]); return 1; }
    L.udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int big = 8 << 20;
    setsockopt(L.udp, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    setsockopt(L.udp, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    L.lst = -1;
    if (L.home) {
        L.peer = a; L.have_peer = true;
        FILE *u = fopen("/dev/urandom", "rb");
        if (!u || fread(&L.nonce, 8, 1, u) != 1) return 1;
        fclose(u);
        if (session_open() != 0) { fprintf(stderr, "cannot open a session (traffic library?)\n"); return 1; }
        struct sockaddr_in la;
        if (!parse_addr(listen_s, &la)) { fprintf(stderr, "bad address %s\n", listen_s); return 1; }
        L.lst = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int one = 1;
        setsockopt(L.lst, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(L.lst, (struct sockaddr *)&la, sizeof la) != 0 || listen(L.lst, 256) != 0) { perror(listen_s); return 1; }
        fprintf(stderr, "home: SOCKS5 on %s, pipe to %s, genome64 %016llx\n", listen_s, argv[2], (unsigned long long)L.genome);
    } else {
        if (bind(L.udp, (struct sockaddr *)&a, sizeof a) != 0) { perror(argv[2]); return 1; }
        fprintf(stderr, "vps: pipe on %s\n", argv[2]);
    }
    L.last_fill = now();
    double quit_at = 0;
    static struct pollfd p[MAXS + 2];
    static int pi[MAXS + 2];
    for (;;) {
        if (quitting && !L.home) { if (L.live && !L.saved && L.far_sent < 0) save_libraries(); break; }
        if (quitting && L.home) {
            if (!quit_at) {
                quit_at = now();
                for (int i = 1; i < MAXS; i++)
                    if (L.s[i].state != S_FREE && L.s[i].state != S_HALF) { frame(OP_CLOSE, i, NULL, 0); stream_free(i); }
            }
            if (L.far_sent >= 0 && L.dec.next_k == L.far_sent && L.acked == L.encoded) { save_libraries(); break; }
            if (now() - quit_at > 15) { fprintf(stderr, "home: the pipe did not drain; libraries not saved\n"); break; }
        }
        int n = 0;
        p[n] = (struct pollfd){ L.udp, POLLIN, 0 }; pi[n++] = -1;
        if (L.lst >= 0) { p[n] = (struct pollfd){ L.lst, POLLIN, 0 }; pi[n++] = -2; }
        bool room = buf_len(&L.txq) < TXQ_MAX && L.encoded - L.acked < WINDOW && !quitting;
        for (int i = 1; i < MAXS; i++) {
            stream_t *s = &L.s[i];
            if (s->state == S_FREE || s->fd < 0) continue;
            short ev = 0;
            if (buf_len(&s->out) || s->state == S_CONNECTING) ev |= POLLOUT;
            if ((s->state == S_GREET || s->state == S_REQ || (s->state == S_OPEN && room))) ev |= POLLIN;
            if (!ev) continue;
            p[n] = (struct pollfd){ s->fd, ev, 0 }; pi[n++] = i;
        }
        bool busy = buf_len(&L.txq) > 0 || L.nb > 0;
        poll(p, (nfds_t)n, busy ? 1 : 10);
        for (int j = 0; j < n; j++) {
            if (!p[j].revents) continue;
            if (pi[j] == -1) {
                uint8_t m[4096];
                struct sockaddr_in from;
                for (int k = 0; k < 256; k++) {
                    socklen_t fl = sizeof from;
                    ssize_t r = recvfrom(L.udp, m, sizeof m, 0, (struct sockaddr *)&from, &fl);
                    if (r <= 0) break;
                    on_udp(m, (size_t)r, &from);
                }
                continue;
            }
            if (pi[j] == -2) { home_accept(); continue; }
            int i = pi[j];
            stream_t *s = &L.s[i];
            if (s->state == S_FREE) continue;
            if (s->state == S_CONNECTING && (p[j].revents & (POLLOUT | POLLERR | POLLHUP))) {
                int err = 0; socklen_t el = sizeof err;
                getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el);
                if (err) { frame(OP_FAIL, i, NULL, 0); stream_free(i); continue; }
                s->state = S_OPEN;
                frame(OP_OPENED, i, NULL, 0);
            }
            if ((p[j].revents & POLLOUT) && buf_len(&s->out)) {
                ssize_t w = write(s->fd, s->out.p + s->out.off, buf_len(&s->out));
                if (w > 0) s->out.off += (size_t)w;
                else if (w < 0 && errno != EAGAIN) {
                    if (s->state == S_DRAIN || !L.home) { if (s->state != S_DRAIN) frame(OP_CLOSE, i, NULL, 0); stream_free(i); continue; }
                    frame(OP_CLOSE, i, NULL, 0);
                    close(s->fd); s->fd = -1; s->out.off = s->out.n = 0; s->state = S_HALF;
                    continue;
                }
                if (s->state == S_DRAIN && !buf_len(&s->out)) { stream_free(i); continue; }
            }
            if (p[j].revents & (POLLIN | POLLHUP | POLLERR)) {
                if (s->state == S_GREET || s->state == S_REQ) {
                    ssize_t r = read(s->fd, s->in + s->nin, sizeof s->in - s->nin);
                    if (r <= 0) { stream_free(i); continue; }
                    s->nin += (size_t)r;
                    socks_feed(i);
                } else if (s->state == S_OPEN && room) {
                    uint8_t b[FRAME_MAX];
                    ssize_t r = read(s->fd, b, sizeof b);
                    if (r > 0) { frame(OP_DATA, i, b, (size_t)r); L.pay_tx += (uint64_t)r; }
                    else if (r == 0 || errno != EAGAIN) {
                        frame(OP_CLOSE, i, NULL, 0);
                        if (L.home) { close(s->fd); s->fd = -1; s->state = S_HALF; }   /* until the host confirms */
                        else stream_free(i);
                    }
                }
            }
        }
        if (L.live && L.joined) pump(true);
        control();
    }
    if (L.live) print_stats();
    session_close();
    return 0;
}
