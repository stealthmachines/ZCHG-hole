/*
 * hdgl_mate_pipe - the browser pipe on the mated lattices, both ways.
 *
 *   hdgl_mate_pipe home <vps-ip:port> [--listen 127.0.0.1:1080] [--pps auto|N]
 *   hdgl_mate_pipe vps  <bind-ip:port>                          [--pps auto|N]
 *
 * The home end is a SOCKS5 proxy; every connection is multiplexed into one
 * byte stream each way (frames op(1) sid(2) len(2) data, as in hdgl_pipe).
 *
 * What crosses the wire: the stream is cut into blocks of up to 64 lattice
 * steps (2,476 bytes of data); a block holds only the steps its data needs. A step is
 * hdgl_mate with 31 strands; each strand's phase and size together are one
 * point of an even 64 x 64 grid (372 bits a step); each step is one wave
 * of 64 samples that sums to zero. The grid is finer than 8-bit rounding
 * always allows, so each step picks the first of 16 shared spreads whose
 * rounded wave the sender itself reads back exactly, and packet 0 says
 * which (4 bits a step). The
 * internet adds no noise to the samples, only their rounding to 8 bits,
 * so the waves can hold this many levels. A block goes out as packets of
 * up to 1,024 samples (4 for a full block), every step spread over all
 * of its packets. The receiver's
 * lattice settles on whatever samples arrive and the bytes are read from it.
 *
 * The digital part, stated plainly: the first 4 bytes of each block are a
 * keyed tag of the rest and the block number. A browser needs every byte
 * exact, so a block whose check fails is asked for again ('N') and sent
 * again. A block missing a packet is read from the samples it has first;
 * it is only asked for again if that reading fails its check.
 *
 * UDP messages, by first byte:
 *   'W' block u32 | packet u8 | seq u32 | steps u8 | try u8 | 1,024 samples
 *   (each time a block is sent again both lattices draw a fresh spread for it,
 *   so a pattern of bytes that rounded badly once is not sent the same way)
 *   'A' u32 blocks delivered    'N' u32 blocks to send again
 *   'R' u32 highest seq | u32 packets received (the pace follows it)
 *   'H'/'h' u64 nonce (hello)   'P'/'Q' f64 (round trip)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hdgl_mate.h"
#include "hdgl_sha256.h"
#include <arpa/inet.h>
#include <errno.h>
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
#define FRAME_MAX 4096
#define TXQ_MAX   (512 * 1024)

#define M_  64                      /* samples a step */
#define S_  31                      /* strands */
#define Q_  64                      /* grid points a side */
#define B_  12                      /* bits a strand */
#define TRIES 16                    /* spreads a step may choose from (4 bits, carried in packet 0) */
#define G   64                      /* steps in a large block */
/* a block holds as many steps as its data needs, 1 to 64 */
#define P   4                       /* packets of a large block */
#define BLOCK_BYTES (G * S_ * B_ / 8)          /* 2,976 */
#define PAY (BLOCK_BYTES - 4)
#define PER 1024                               /* samples a packet */
#define PKT (1 + 4 + 1 + 4 + 1 + 1 + G / 2 + PER)
static size_t payg(int g) { return (size_t)g * S_ * B_ / 8 - 4; }   /* data bytes in a block of g steps */
static int npg(int g) { return (g * M_ + PER - 1) / PER; }          /* its packets */

#define RING 4096                              /* blocks */
#define WINDOW 1024                            /* blocks in flight */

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

typedef struct { int fd, state; buf_t out; uint8_t in[600]; size_t nin; } stream_t;

typedef struct {                   /* a block being received */
    int8_t samp[G * M_];
    uint8_t got;                   /* packets arrived, one bit each */
    uint8_t steps, np, try_;       /* steps in the block, its packets, which sending */
    bool done;
    double first_at, asked_at;
    uint8_t pay[PAY];
    uint8_t st[G];                 /* each step's spread, from packet 0 */
} rblock_t;

static struct {
    bool home, joined, have_peer, autopace;
    int udp, lst;
    struct sockaddr_in peer;
    uint64_t nonce;
    hdgl_mate_t ctx, crx;          /* the lattice we send on, and the one we read */
    uint8_t secret[256], ktx[32], krx[32];
    size_t secret_len;
    /* sending */
    buf_t txq;
    uint8_t (*sring)[BLOCK_BYTES];
    uint8_t *ssteps, *stry;
    uint32_t sent, acked, seq;
    double pps, tokens, last_fill, pmin, pmax, last_progress;
    uint32_t rep_seq, rep_cnt;
    /* receiving */
    rblock_t *rring;
    uint32_t next, high;
    uint32_t maxseq; uint64_t pk_rx;
    double srtt;
    /* the byte stream parser */
    uint8_t hdr[5]; int nh; bool in_data;
    uint8_t data[FRAME_MAX]; int nd, op, sid, len;
    stream_t s[MAXS];
    int next_sid;
    /* stats */
    uint64_t pay_tx, pay_rx, wire_tx, wire_rx, blocks_tx, blocks_rx, resent, absorbed, repaired, full, respread;
} L;

static volatile sig_atomic_t quitting;
static void on_sig(int s) { (void)s; quitting = 1; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

/* a block's 4-byte tag: HMAC-SHA256(direction key, block number | data), so a
 * block changed on the way, or made without the key, is refused (and asked
 * for again) */
static uint32_t blk_tag(const uint8_t key[32], uint32_t blk, const uint8_t *p, size_t n) {
    static uint8_t m[4 + BLOCK_BYTES];
    memcpy(m, &blk, 4); memcpy(m + 4, p, n);
    uint8_t d[32]; uint32_t t;
    hdgl_hmac_sha256(key, 32, m, 4 + n, d);
    memcpy(&t, d, 4);
    return t;
}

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

/* ---------------------------------------------------- bits <-> lattice */

static unsigned get_bits(const uint8_t *d, size_t bit, int k) {
    unsigned v = 0;
    for (int i = 0; i < k; i++, bit++) v |= (unsigned)(d[bit / 8] >> (bit % 8) & 1) << i;
    return v;
}
static void put_bits(uint8_t *d, size_t bit, int k, unsigned v) {
    for (int i = 0; i < k; i++, bit++) if (v >> i & 1) d[bit / 8] |= (uint8_t)(1u << (bit % 8));
}

/* the samples of block b go out as its packets, each step spread over all of them */
static uint64_t step_n(uint32_t b, int j, int t) { return ((uint64_t)t << 40) + (uint64_t)b * G + (uint64_t)j; }

/* encode block b at try t; true if the sender itself reads it back intact */
/* encode block b at try t: each step takes the first of TRIES spreads whose
 * wave, rounded to 8-bit samples, the sender itself reads back exactly */
static bool encode_block(uint32_t b, int t, int8_t x[G][M_], uint8_t st[G]) {
    const uint8_t *blk = L.sring[b % RING];
    int g = L.ssteps[b % RING];
    bool have[M_];
    for (int m = 0; m < M_; m++) have[m] = true;
    for (int j = 0; j < g; j++) {
        unsigned sym[MATE_MAXS], back[MATE_MAXS];
        for (int k = 0; k < S_; k++) sym[k] = get_bits(blk, (size_t)(j * S_ + k) * B_, B_);
        int k;
        for (k = 0; k < TRIES; k++) {
            hdgl_mate_encode(&L.ctx, step_n(b, j, t * TRIES + k), sym, x[j]);
            hdgl_mate_decode(&L.ctx, step_n(b, j, t * TRIES + k), x[j], have, back);
            if (!memcmp(sym, back, sizeof(unsigned) * S_)) break;
            L.respread++;
        }
        if (k == TRIES) return false;
        st[j] = (uint8_t)k;
    }
    return true;
}

static void send_block(uint32_t b) {
    static int8_t x[G][M_];
    uint8_t st[G];
    int g = L.ssteps[b % RING], np = npg(g);
    for (int k = 0; k < 16 && !encode_block(b, L.stry[b % RING], x, st); k++) L.stry[b % RING]++;
    int t = L.stry[b % RING];
    for (int p = 0; p < np; p++) {
        uint8_t pkt[PKT];
        pkt[0] = 'W'; memcpy(pkt + 1, &b, 4); pkt[5] = (uint8_t)p; memcpy(pkt + 6, &L.seq, 4); L.seq++; pkt[10] = (uint8_t)g; pkt[11] = (uint8_t)t;
        size_t o = 12;
        if (p == 0) for (int j = 0; j < g; j += 2) pkt[o++] = (uint8_t)(st[j] | (j + 1 < g ? st[j + 1] << 4 : 0));
        for (int j = 0; j < g; j++) for (int m = 0; m < M_; m++) if ((j * 3 + m) % np == p) pkt[o++] = (uint8_t)x[j][m];
        udp_send(pkt, o);
    }
}

static void pump(void) {
    double t = now();
    L.tokens += (t - L.last_fill) * L.pps / P;               /* blocks a second */
    if (L.tokens > 16) L.tokens = 16;
    /* tokens count large blocks; a small block costs a quarter */
    L.last_fill = t;
    while (L.sent - L.acked < WINDOW && L.tokens >= 1 && buf_len(&L.txq)) {
        size_t have = buf_len(&L.txq);
        int g = G;                                             /* only the steps the data needs */
        while (g > 1 && payg(g - 1) >= have) g--;
        size_t pay = payg(g);
        size_t n = have < pay ? have : pay;                    /* a short block: op 0 pads */
        uint8_t *blk = L.sring[L.sent % RING];
        L.ssteps[L.sent % RING] = (uint8_t)g;
        L.stry[L.sent % RING] = 0;
        memset(blk, 0, BLOCK_BYTES);
        memcpy(blk + 4, L.txq.p + L.txq.off, n);
        L.txq.off += n;
        uint32_t crc = blk_tag(L.ktx, L.sent, blk + 4, pay);
        memcpy(blk, &crc, 4);
        send_block(L.sent);
        L.sent++; L.blocks_tx++;
        L.tokens -= (double)g / G;
    }
}

/* ------------------------------------------------------- the byte stream */

static void stream_free(int i) {
    stream_t *s = &L.s[i];
    if (s->fd >= 0) close(s->fd);
    s->fd = -1; s->state = S_FREE; s->nin = 0; s->out.off = s->out.n = 0;
}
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
    if (fd < 0 || (r < 0 && errno != EINPROGRESS)) { if (fd >= 0) close(fd); frame(OP_FAIL, sid, NULL, 0); return; }
    s->fd = fd;
    s->state = r == 0 ? S_OPEN : S_CONNECTING;
    if (r == 0) frame(OP_OPENED, sid, NULL, 0);
}

static void dispatch(int op, int sid, const uint8_t *d, int len) {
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
        if (s->state == S_OPEN || s->state == S_CONNECTING) { buf_put(&s->out, d, (size_t)len); L.pay_rx += (uint64_t)len; }
        break;
    case OP_CLOSE:
        if (s->state == S_HALF) { stream_free(sid); break; }
        if (s->state == S_FREE || s->state == S_DRAIN) break;
        if (!L.home) frame(OP_CLOSE, sid, NULL, 0);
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

/* --------------------------------------------------------- receiving */

/* the lattice settles on the samples block b has; true if its check holds */
static bool read_block(uint32_t b) {
    rblock_t *r = &L.rring[b % RING];
    uint8_t blk[BLOCK_BYTES];
    memset(blk, 0, sizeof blk);
    int g = r->steps, np = r->np;
    for (int j = 0; j < g; j++) {
        bool have[M_];
        for (int m = 0; m < M_; m++) have[m] = r->got >> ((j * 3 + m) % np) & 1;
        unsigned sym[MATE_MAXS];
        hdgl_mate_decode(&L.crx, step_n(b, j, r->try_ * TRIES + r->st[j]), r->samp + j * M_, have, sym);
        for (int k = 0; k < S_; k++) put_bits(blk, (size_t)(j * S_ + k) * B_, B_, sym[k]);
    }
    size_t pay = payg(g);
    uint32_t crc;
    memcpy(&crc, blk, 4);
    if (crc != blk_tag(L.krx, b, blk + 4, pay)) return false;
    memset(r->pay, 0, PAY);
    memcpy(r->pay, blk + 4, pay);
    r->done = true;
    L.blocks_rx++;
    if (r->got == (1u << np) - 1) L.full++; else L.absorbed++;
    return true;
}

static void ask_again(uint32_t b) {
    rblock_t *r = &L.rring[b % RING];
    double t = now();
    if (t - r->asked_at < 1.5 * L.srtt + 0.01) return;
    r->asked_at = t;
    r->got = 0; r->first_at = 0;
    uint8_t m[5] = { 'N' };
    memcpy(m + 1, &b, 4);
    udp_send(m, 5);
    L.repaired++;
}

static void on_packet(const uint8_t *m, size_t len) {
    uint32_t b, sq; memcpy(&b, m + 1, 4); memcpy(&sq, m + 6, 4);
    int p = m[5], g = m[10], np = npg(g);
    if (g < 1 || g > G || p >= np || b < L.next || b >= L.next + RING) return;
    if (sq > L.maxseq) L.maxseq = sq;
    L.pk_rx++;
    rblock_t *r = &L.rring[b % RING];
    if (r->done) return;
    int t = m[11];
    if (r->got && t != r->try_) {
        if ((uint8_t)(t - r->try_) >= 128) return;          /* an older sending */
        r->got = 0;                                        /* a newer one: start the block again */
    }
    if (!r->got) { r->first_at = now(); r->steps = (uint8_t)g; r->np = (uint8_t)np; r->try_ = (uint8_t)t; memset(r->st, 0, sizeof r->st); }
    if (r->steps != g) return;
    size_t o = 12, want = 12 + (p == 0 ? (size_t)(g + 1) / 2 : 0);
    for (int j = 0; j < g; j++) for (int mm = 0; mm < M_; mm++) want += (j * 3 + mm) % np == p;
    if (len != want) return;
    if (p == 0) for (int j = 0; j < g; j += 2) { r->st[j] = m[o] & 15; if (j + 1 < g) r->st[j + 1] = m[o] >> 4; o++; }
    for (int j = 0; j < g; j++) for (int mm = 0; mm < M_; mm++) if ((j * 3 + mm) % np == p) r->samp[j * M_ + mm] = (int8_t)m[o++];
    r->got |= (uint8_t)(1u << p);
    if (b >= L.high) L.high = b + 1;
    if (r->got == (1u << np) - 1 && !read_block(b)) ask_again(b);
}

static void deliver(void) {
    double t = now();
    /* blocks still missing packets after a while: read them from what they have */
    for (uint32_t b = L.next; b < L.high; b++) {
        rblock_t *r = &L.rring[b % RING];
        if (r->done) continue;
        double wait = 0.5 * L.srtt + 0.02;
        if (r->got && t - r->first_at > wait) { if (!read_block(b)) ask_again(b); }
        else if (!r->got && b + 1 < L.high && t - r->asked_at > 1.5 * L.srtt + 0.02) ask_again(b);   /* all 4 lost */
    }
    while (L.rring[L.next % RING].done) {
        rblock_t *r = &L.rring[L.next % RING];
        size_t pay = payg(r->steps);
        static FILE *dump; static bool tried;
        if (!tried) { tried = true; const char *e = getenv("MATE_DUMP"); if (e) dump = fopen(e, "wb"); }
        if (dump) { fwrite(r->pay, 1, pay, dump); fflush(dump); }       /* what the lattices carried, for measuring */
        for (size_t i = 0; i < pay; i++) parse_byte(r->pay[i]);
        memset(r, 0, sizeof *r);
        L.next++;
    }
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
        char t[300]; size_t need;
        if (s->in[3] == 1) {
            need = 10; if (s->nin < need) return;
            snprintf(t, sizeof t, "%u.%u.%u.%u:%u", s->in[4], s->in[5], s->in[6], s->in[7], s->in[8] << 8 | s->in[9]);
        } else if (s->in[3] == 3) {
            need = 7 + (size_t)s->in[4]; if (s->nin < need) return;
            snprintf(t, sizeof t, "%.*s:%u", s->in[4], (char *)s->in + 5, s->in[5 + s->in[4]] << 8 | s->in[6 + s->in[4]]);
        } else if (s->in[3] == 4) {
            need = 22; if (s->nin < need) return;
            char a[64]; inet_ntop(AF_INET6, s->in + 4, a, sizeof a);
            snprintf(t, sizeof t, "[%s]:%u", a, s->in[20] << 8 | s->in[21]);
        } else { socks_reply(s, 8); stream_free(i); return; }
        frame(OP_OPEN, i, t, strlen(t));
        s->state = S_WAIT; s->nin = 0;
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

/* this session's keys: HKDF-SHA256 of the shared secret, salted with the
 * session nonce, one per direction so no key ever encodes two streams */
static void session_keys(void) {
    uint8_t salt[8], k[32];
    memcpy(salt, &L.nonce, 8);
    hdgl_hkdf_sha256(salt, 8, L.secret, L.secret_len, "hdgl-mate home->vps", 19, k, 32);
    hdgl_mate_key(L.home ? &L.ctx : &L.crx, k);
    memcpy(L.home ? L.ktx : L.krx, k, 32);
    hdgl_hkdf_sha256(salt, 8, L.secret, L.secret_len, "hdgl-mate vps->home", 19, k, 32);
    hdgl_mate_key(L.home ? &L.crx : &L.ctx, k);
    memcpy(L.home ? L.krx : L.ktx, k, 32);
}

static void session_reset(void) {
    for (int i = 1; i < MAXS; i++) if (L.s[i].state != S_FREE) stream_free(i);
    L.txq.off = L.txq.n = 0;
    L.sent = L.acked = L.seq = 0; L.next = L.high = 0; L.maxseq = 0; L.pk_rx = 0;
    L.rep_seq = L.rep_cnt = 0;
    memset(L.rring, 0, RING * sizeof *L.rring);
    L.nh = 0; L.in_data = false;
    L.pay_tx = L.pay_rx = L.wire_tx = L.wire_rx = L.blocks_tx = L.blocks_rx = L.resent = L.absorbed = L.repaired = L.full = L.respread = 0;
    if (L.autopace) L.pps = 1000;
}

static void on_udp(const uint8_t *m, size_t r, const struct sockaddr_in *from) {
    L.wire_rx += r + 28;
    if (r == 9 && m[0] == 'H' && !L.home) {
        uint64_t nonce; memcpy(&nonce, m + 1, 8);
        if (!L.joined || nonce != L.nonce) {
            session_reset();
            L.nonce = nonce; L.peer = *from; L.have_peer = true; L.joined = true;
            session_keys();
            fprintf(stderr, "vps: session %016llx from %s:%u\n", (unsigned long long)nonce, inet_ntoa(from->sin_addr),
                    ntohs(from->sin_port));
        }
        uint8_t h[9] = { 'h' }; memcpy(h + 1, &L.nonce, 8);
        udp_send(h, 9);
        return;
    }
    if (!L.have_peer || from->sin_addr.s_addr != L.peer.sin_addr.s_addr || from->sin_port != L.peer.sin_port) return;
    if (r == 9 && m[0] == 'h' && L.home && !L.joined) {
        uint64_t nonce; memcpy(&nonce, m + 1, 8);
        if (nonce == L.nonce) { L.joined = true; fprintf(stderr, "home: joined\n"); }
        return;
    }
    if (!L.joined) return;
    if (m[0] == 'W' && r > 12 && r <= PKT) on_packet(m, r);
    else if (m[0] == 'A' && r == 5) {
        uint32_t a; memcpy(&a, m + 1, 4);
        if (a > L.acked && a <= L.sent) { L.acked = a; L.last_progress = now(); }
    } else if (m[0] == 'N' && r == 5) {
        uint32_t b; memcpy(&b, m + 1, 4);
        if (b >= L.acked && b < L.sent) { L.stry[b % RING]++; send_block(b); L.resent++; }
    } else if (m[0] == 'R' && r == 9 && L.autopace) {
        uint32_t ms, mc; memcpy(&ms, m + 1, 4); memcpy(&mc, m + 5, 4);
        if (ms > L.rep_seq + 40) {
            double lost = 1.0 - (double)(mc - L.rep_cnt) / (double)(ms - L.rep_seq);
            if (lost > 0.04) L.pps *= 0.85; else if (lost < 0.02) L.pps *= 1.03;
            if (L.pps < 200) L.pps = 200;
            if (L.pps > 20000) L.pps = 20000;
            L.rep_seq = ms; L.rep_cnt = mc;
        }
    } else if (m[0] == 'P' && r == 9) {
        uint8_t q[9]; memcpy(q, m, 9); q[0] = 'Q'; udp_send(q, 9);
    } else if (m[0] == 'Q' && r == 9) {
        double sent; memcpy(&sent, m + 1, 8);
        double rtt = now() - sent;
        if (rtt > 0 && rtt < 10) L.srtt = 0.875 * L.srtt + 0.125 * rtt;
    }
}

static void print_stats(void) {
    int open = 0;
    for (int i = 0; i < MAXS; i++) open += L.s[i].state != S_FREE;
    fprintf(stderr, "%s: sent %llu B in %llu blocks (%llu sent again, %llu re-spread before sending) -> %llu wire B (%.2fx); received %llu B in %llu blocks: "
                    "%llu whole, %llu read from the samples they had, %llu asked again; %llu wire B (%.2fx); rtt %.0f ms; "
                    "pace %.0f pk/s; %d streams\n",
            L.home ? "home" : "vps", (unsigned long long)L.pay_tx, (unsigned long long)L.blocks_tx, (unsigned long long)L.resent, (unsigned long long)L.respread,
            (unsigned long long)L.wire_tx, L.pay_tx ? (double)L.wire_tx / (double)L.pay_tx : 0, (unsigned long long)L.pay_rx,
            (unsigned long long)L.blocks_rx, (unsigned long long)L.full, (unsigned long long)L.absorbed,
            (unsigned long long)L.repaired, (unsigned long long)L.wire_rx, L.pay_rx ? (double)L.wire_rx / (double)L.pay_rx : 0,
            L.srtt * 1e3, L.pps, open);
}

static void control(void) {
    static double last_ack, last_ping, last_stats, last_hello, last_rep;
    static uint32_t acked_sent = ~0u;
    double t = now();
    if (L.home && !L.joined && t - last_hello > 0.2) {
        uint8_t h[9] = { 'H' }; memcpy(h + 1, &L.nonce, 8);
        udp_send(h, 9); last_hello = t;
    }
    if (!L.joined) return;
    deliver();
    if ((L.next != acked_sent && t - last_ack > 0.005) || t - last_ack > 0.1) {
        uint8_t a[5] = { 'A' }; memcpy(a + 1, &L.next, 4);
        udp_send(a, 5); acked_sent = L.next; last_ack = t;
    }
    if (L.pk_rx && t - last_rep > 0.1) {
        uint8_t rb[9] = { 'R' }; uint32_t c = (uint32_t)L.pk_rx;
        memcpy(rb + 1, &L.maxseq, 4); memcpy(rb + 5, &c, 4);
        udp_send(rb, 9); last_rep = t;
    }
    /* the tail went missing: nothing acknowledged for a while */
    if (L.acked < L.sent && t - L.last_progress > 2 * L.srtt + 0.1) {
        send_block(L.acked); L.resent++; L.last_progress = t;
    }
    if (t - last_ping > 0.1) { uint8_t p[9] = { 'P' }; memcpy(p + 1, &t, 8); udp_send(p, 9); last_ping = t; }
    if (t - last_stats > 10) { print_stats(); last_stats = t; }
}

static bool parse_addr(const char *s, struct sockaddr_in *a) {
    char host[64]; const char *c = strrchr(s, ':');
    if (!c || (size_t)(c - s) >= sizeof host) return false;
    memcpy(host, s, (size_t)(c - s)); host[c - s] = 0;
    memset(a, 0, sizeof *a); a->sin_family = AF_INET; a->sin_port = htons((uint16_t)atoi(c + 1));
    return inet_pton(AF_INET, host, &a->sin_addr) == 1;
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "home") && strcmp(argv[1], "vps"))) {
        fprintf(stderr, "usage: hdgl_mate_pipe home <vps-ip:port> --key <file> [--listen 127.0.0.1:1080] [--pps auto|N]\n"
                        "       hdgl_mate_pipe vps <bind-ip:port> --key <file> [--pps auto|N]\n");
        return 1;
    }
    L.home = !strcmp(argv[1], "home");
    const char *listen_s = "127.0.0.1:1080", *key_s = NULL;
    L.autopace = true; L.pps = 1000;
    for (int i = 3; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--listen")) listen_s = argv[i + 1];
        else if (!strcmp(argv[i], "--key")) key_s = argv[i + 1];
        else if (!strcmp(argv[i], "--pps")) { if (strcmp(argv[i + 1], "auto")) { L.autopace = false; L.pps = atof(argv[i + 1]); } }
    }
    if (hdgl_mate_init_grid(&L.ctx, M_, S_, Q_) != 0 || L.ctx.bits != B_) { fprintf(stderr, "lattice shape\n"); return 1; }
    L.ctx.gain *= 1.2;              /* the finer grid reads best a little louder (simulated: fewest re-spreads) */
    L.crx = L.ctx;
    if (!key_s) { fprintf(stderr, "--key <file> is required: the keyed lattice is the pipe's encryption\n"); return 1; }
    FILE *kf = fopen(key_s, "rb");
    if (!kf) { perror(key_s); return 1; }
    L.secret_len = fread(L.secret, 1, sizeof L.secret, kf);
    fclose(kf);
    if (L.secret_len < 16) { fprintf(stderr, "%s: the key needs at least 16 bytes\n", key_s); return 1; }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    L.sring = malloc((size_t)RING * BLOCK_BYTES);
    L.rring = calloc(RING, sizeof *L.rring);
    L.ssteps = calloc(RING, 1);
    L.stry = calloc(RING, 1);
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
        session_reset();
        session_keys();
        struct sockaddr_in la;
        if (!parse_addr(listen_s, &la)) { fprintf(stderr, "bad address %s\n", listen_s); return 1; }
        L.lst = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int one = 1;
        setsockopt(L.lst, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(L.lst, (struct sockaddr *)&la, sizeof la) != 0 || listen(L.lst, 256) != 0) { perror(listen_s); return 1; }
        fprintf(stderr, "home: SOCKS5 on %s, mated lattices to %s\n", listen_s, argv[2]);
    } else {
        if (bind(L.udp, (struct sockaddr *)&a, sizeof a) != 0) { perror(argv[2]); return 1; }
        fprintf(stderr, "vps: mated lattices on %s\n", argv[2]);
    }
    L.last_fill = now();
    static struct pollfd p[MAXS + 2];
    static int pi[MAXS + 2];
    while (!quitting) {
        int n = 0;
        p[n] = (struct pollfd){ L.udp, POLLIN, 0 }; pi[n++] = -1;
        if (L.lst >= 0) { p[n] = (struct pollfd){ L.lst, POLLIN, 0 }; pi[n++] = -2; }
        bool room = buf_len(&L.txq) < TXQ_MAX && L.sent - L.acked < WINDOW;
        for (int i = 1; i < MAXS; i++) {
            stream_t *s = &L.s[i];
            if (s->state == S_FREE || s->fd < 0) continue;
            short ev = 0;
            if (buf_len(&s->out) || s->state == S_CONNECTING) ev |= POLLOUT;
            if (s->state == S_GREET || s->state == S_REQ || (s->state == S_OPEN && room)) ev |= POLLIN;
            if (!ev) continue;
            p[n] = (struct pollfd){ s->fd, ev, 0 }; pi[n++] = i;
        }
        poll(p, (nfds_t)n, buf_len(&L.txq) ? 1 : 5);
        for (int j = 0; j < n; j++) {
            if (!p[j].revents) continue;
            if (pi[j] == -1) {
                uint8_t m[2048]; struct sockaddr_in from;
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
                s->state = S_OPEN; frame(OP_OPENED, i, NULL, 0);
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
                    s->nin += (size_t)r; socks_feed(i);
                } else if (s->state == S_OPEN && room) {
                    uint8_t b[FRAME_MAX];
                    ssize_t r = read(s->fd, b, sizeof b);
                    if (r > 0) { frame(OP_DATA, i, b, (size_t)r); L.pay_tx += (uint64_t)r; }
                    else if (r == 0 || errno != EAGAIN) {
                        frame(OP_CLOSE, i, NULL, 0);
                        if (L.home) { close(s->fd); s->fd = -1; s->state = S_HALF; } else stream_free(i);
                    }
                }
            }
        }
        if (L.joined) pump();
        control();
    }
    print_stats();
    return 0;
}
