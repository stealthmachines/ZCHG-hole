/* pipe_lib.c - the hybrid pipe as a library (see pipe_lib.h). The protocol is pipe_udp.c's, made long-lived and two-way:
 *
 *   each node has, per peer, a SENDING role (hello, session key, genome S, ring, window of frames in flight, selective resend)
 *   and a RECEIVING role (answers hellos, tag check, decrypt, reorder buffer, genome R, applies frames in order).
 *   One datagram = one byte of direction (1: to the receiving role, 2: to the sending role) + the datagram of pipe_udp.c.
 *   The stream between the two roles is a sequence of messages, each [length u16][bytes]; the receiving role hands each whole message to the callback.
 *
 * Differences from the one-shot tool, all for living on a link for weeks:
 *   - a lost answer is answered again (a repeated hello gets the same answer; the one R that was taken, repeated, gets the same ack, changing nothing);
 *   - the session is renewed (fresh hello, fresh key) after limit frames, once the window has drained; the genome carries over;
 *   - a peer that stops answering is declared lost after about 60 resends; messages still unsent are dropped (the caller sends them another way: pipe_send says -1 when there is no session);
 *   - no end check and no zero-run frame (messages are small); nothing is written past a buffer whatever arrives.
 * What it does not do: reach a peer behind NAT that cannot take datagrams (the roles need a path both ways), or protect the traffic's size and timing. */
#define _GNU_SOURCE
#include "pipe_lib.h"
#include "z8.h"
#include "dna.h"
#include "aether.h"
#include "pipe_auth.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAXSYM 643
#define SYMSPEC 1378
#define RAWMAX 1378
#define WSLOTS 1024
#define WMASK (WSLOTS - 1)
#define SEQM 0x00FFFFFFu
#define MTUB 1400
#define DGMAX (MTUB + 16)
#define MAXPEERS 64
#define QMAX 262144
#define MSGMAX 65000
#define HARDSEQ (SEQM - 70000)           /* the sequence never runs past this: after the soft limit only the bytes already queued (at most QMAX) are sent */
#define OUTMAX 170000                   /* 643 symbols x a run of 255: the most a coded frame can expand to */

#ifdef PIPE_DEBUG
#define DBG(...) fprintf(stderr, __VA_ARGS__)
#else
#define DBG(...) ((void)0)
#endif
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

typedef struct { uint32_t seq, step; uint8_t kind, plain; int m, steps, rn; uint16_t sym[MAXSYM]; uint8_t raw[MTUB]; } slot_t;   /* kind: 0 empty, 1 raw, 2 coded (plain: its symbols are the bytes themselves), 3 wave frame */
typedef struct { uint8_t buf[DGMAX]; size_t len; double sent; int acked, tries; } inf_t;

typedef struct peer {
    uint32_t ip; struct sockaddr_in addr; int used, rxonly;
    /* receiving role */
    int r_ks_ok, r_pend, r_keep; uint8_t r_ks[KEYB], r_pks[KEYB], r_pub[KEYB], r_ns[8], r_nr[8], r_lastR[TAGB];
    dna_t *R; ae_link_t arx; int r_loaded; z8_t base; uint32_t bstep, next, repoch; int broken; slot_t *sl;
    uint8_t *stream; size_t slen, scap;
    /* sending role */
    int st;                                  /* 0 down, 1 hello sent, 2 R sent, 3 up */
    uint8_t s_ks[KEYB], s_pub[KEYB], s_ns[8], s_nr[8], epoch; dna_t *S; ae_link_t atx; int s_loaded; z8_t tx;
    uint32_t seq, lo, steps; double srtt, rto, st_t, next_try; int st_tries;
    inf_t *inf; uint8_t *q; size_t qn;
    uint8_t held[DGMAX]; size_t held_n;
} peer;

struct pipe_ctx {
    int fd; uint8_t key[256]; size_t klen; char gdir[256]; pipe_msg_cb cb; void *user;
    pthread_mutex_t mx; peer *peers[MAXPEERS]; int np;
    int W, codec; uint32_t limit; int imp_loss, imp_swap, imp_dup, imp_delay, imp_jit; uint64_t imp_r;
    struct dly { double due; struct sockaddr_in to; size_t n; uint8_t b[DGMAX]; } *dq; int dq_n;   /* datagrams held back to emulate a long link (tests only) */
    pipe_stats st; uint16_t sym[SYMSPEC + 64]; uint8_t bad[SYMSPEC + 64], out[OUTMAX], dg[2048];
};

static peer *find(pipe_ctx *c, uint32_t ip) { for (int i = 0; i < c->np; i++) if (c->peers[i]->ip == ip) return c->peers[i]; return NULL; }
static void gpath(pipe_ctx *c, peer *p, const char *what, char *out, size_t cap) {
    struct in_addr a = { p->ip }; snprintf(out, cap, "%s/%s.%s.genome", c->gdir, inet_ntoa(a), what);
}
static void raw_send(pipe_ctx *c, const struct sockaddr_in *to, const uint8_t *b, size_t n) { sendto(c->fd, b, n, 0, (const struct sockaddr *)to, sizeof *to); c->st.wire_out += n + 28; }
static void send_data(pipe_ctx *c, peer *p, const uint8_t *b, size_t n);
static void send_now(pipe_ctx *c, peer *p, const uint8_t *b, size_t n) {
    if (c->imp_delay > 0) {                                                                /* held for delay +- jitter, then really sent (by dly_flush) */
        if (!c->dq) c->dq = calloc(4096, sizeof *c->dq);
        if (!c->dq || c->dq_n >= 4096) return;
        struct dly *d = &c->dq[c->dq_n++]; d->to = p->addr; d->n = n; memcpy(d->b, b, n);
        d->due = now() + (c->imp_delay + (c->imp_jit ? (int)(xs(&c->imp_r) % (2 * (unsigned)c->imp_jit + 1)) - c->imp_jit : 0)) / 1000.0; return;
    }
    raw_send(c, &p->addr, b, n);
}
static void dly_flush(pipe_ctx *c) {
    double t = now(); for (int i = 0; i < c->dq_n; ) { if (c->dq[i].due <= t) { raw_send(c, &c->dq[i].to, c->dq[i].b, c->dq[i].n); c->dq[i] = c->dq[--c->dq_n]; } else i++; }
}
static void send_data(pipe_ctx *c, peer *p, const uint8_t *b, size_t n) {                  /* the data path, with the test impairments */
    if (c->imp_loss && (int)(xs(&c->imp_r) % node A) < c->imp_loss) { c->st.wire_out += n + 28; return; }
    if (c->imp_swap && !p->held_n && (int)(xs(&c->imp_r) % node A) < c->imp_swap) { memcpy(p->held, b, n); p->held_n = n; return; }
    send_now(c, p, b, n); if (c->imp_dup && (int)(xs(&c->imp_r) % node A) < c->imp_dup) send_now(c, p, b, n);
    if (p->held_n) { send_now(c, p, p->held, p->held_n); p->held_n = 0; }
}

/* ------------------------------------------------------------ the sending role */
static void s_start(pipe_ctx *c, peer *p) {                                              /* hello */
    uint8_t m[1 + 11 + TAGB]; if (!pa_random(p->s_ns, 8)) return;
    m[0] = 1; m[1] = m[2] = 0; m[3] = 'H'; memcpy(m + 4, p->s_ns, 8); pa_tag(c->key, c->klen, 'H', m + 1, 11, m + 12);
    raw_send(c, &p->addr, m, sizeof m); p->st = 1; p->st_t = now(); p->st_tries = 1; p->held_n = 0;
}
static void s_send_R(pipe_ctx *c, peer *p) {
    uint8_t m[1 + 12 + TAGB]; m[0] = 1; m[1] = m[2] = 0; m[3] = 'R'; m[4] = p->epoch; uint64_t fp = dna_fingerprint(p->S); memcpy(m + 5, &fp, 8);
    pa_tag(p->s_ks, KEYB, 'R', m + 1, 12, m + 13); raw_send(c, &p->addr, m, sizeof m);
}
static void s_down(pipe_ctx *c, peer *p, double wait) { (void)c; p->st = 0; p->qn = 0; p->next_try = now() + wait; }

/* Spiral8 carries 9-bit symbols: n bytes are packed 8 bits into each 9, behind a 2-byte length, and padded to a whole number of 9-byte groups (8 symbols) */
static int pack9(const uint8_t *d, size_t n, uint16_t *sym) {
    uint8_t buf[760]; size_t tot = 2 + n; tot = (tot + 8) / 9 * 9; memset(buf, 0, tot); buf[0] = (uint8_t)n; buf[1] = (uint8_t)(n >> 8); memcpy(buf + 2, d, n);
    int m = (int)(tot * 8 / 9); for (int i = 0; i < m; i++) { uint32_t v = 0; for (int k = 0; k < 9; k++) { size_t bit = (size_t)i * 9 + (size_t)k; v |= (uint32_t)((buf[bit >> 3] >> (bit & 7)) & 1) << k; } sym[i] = (uint16_t)v; }
    return m;
}
static long unpack9(const uint16_t *sym, int m, uint8_t *out) {                           /* the byte count, or -1 if the symbols do not hold a whole message */
    uint8_t buf[760]; if (m < 8 || m > 643) return -1; size_t bytes = (size_t)m * 9 / 8; memset(buf, 0, sizeof buf);
    for (int i = 0; i < m; i++) for (int k = 0; k < 9; k++) { size_t bit = (size_t)i * 9 + (size_t)k; if ((sym[i] >> k) & 1) buf[bit >> 3] |= (uint8_t)(1u << (bit & 7)); }
    size_t n = (size_t)(buf[0] | buf[1] << 8); if (n == 0 || 2 + n > bytes) return -1; memcpy(out, buf + 2, n); return (long)n;
}
static void tx_pump(pipe_ctx *c, peer *p) {                                              /* build and send frames while the window has room and bytes are queued */
    while (p->st == 3 && p->qn && p->seq - p->lo < (uint32_t)c->W && (p->seq < c->limit || p->qn) && p->seq < HARDSEQ) {
        inf_t *f = &p->inf[p->seq & WMASK]; uint8_t *b = f->buf + 1; size_t used = 0, fl = 0; int israw = 0, special = 0, plain = 0;
        if (c->codec == PIPE_CODEC_WAVE) {                                               /* the aether wave link: the bytes shaped as waves, one frame per 434 bytes; the genome is not used */
            size_t chunk = p->qn < AE_PAY_MAX ? p->qn : AE_PAY_MAX; b[0] = 0xFE; b[1] = 0xFF;
            ae_link_t save = p->atx, chk = p->atx; size_t k = ae_send(&p->atx, p->q, chunk, b + 2);
            static uint8_t rd[AE_PAY_MAX + 8];                                            /* the wave link rounds samples and falls back on its last spread when none reads back: read the frame back here, and if it does not match, this frame goes the hybrid way and the ring does not move */
            int back = k && 2 + k <= MTUB ? ae_recv(&chk, b + 2, k, rd) : -1;
            if (back == (int)chunk && !memcmp(rd, p->q, chunk)) { used = chunk; fl = 2 + k; israw = 1; special = 1; }
            else { p->atx = save; b[0] = b[1] = 0; }
        } else if (c->codec == PIPE_CODEC_SPIRAL8) {                                       /* Spiral8: the bytes are the symbols of a dense step frame; the genome is not used */
            size_t chunk = p->qn < 700 ? p->qn : 700; int m = pack9(p->q, chunk, c->sym);
            z8_t before = p->tx; fl = z8d_tx(&p->tx, c->sym, m, b); unsigned lw = (unsigned)(b[0] | b[1] << 8);
            if (lw == 0x0000 || lw == 0xFFFF || lw == 0xFFFE) p->tx = before;               /* the lock word collides with a frame marker: this one frame goes the hybrid raw way (below) */
            else { used = chunk; plain = 1; special = 1; }
        }
        if (!special) {
            size_t chunk = p->qn < 20000 ? p->qn : 20000; if (c->codec != PIPE_CODEC_HYBRID && chunk > RAWMAX) chunk = RAWMAX;   /* a frame that is not genome-coded (plain, or a wave or Spiral8 frame that fell back) carries at most RAWMAX bytes */
            int m = dna_encode(p->S, p->q, chunk, c->sym, SYMSPEC, &used);
            if (m > MAXSYM && used > RAWMAX) { dna_rollback(p->S); m = dna_encode(p->S, p->q, chunk, c->sym, MAXSYM, &used); }
            int coded = m <= MAXSYM && c->codec != PIPE_CODEC_PLAIN && c->codec != PIPE_CODEC_SPIRAL8, raw = !coded; size_t cl = 0;
            if (coded) { int ms = 1; while (z8d_cap(ms) < m) ms++; cl = Z8_LOCK + (size_t)ms * Z8_STEP; if (used <= RAWMAX && 2 + used < cl) raw = 1; }
            if (!raw) { z8_t before = p->tx; fl = z8d_tx(&p->tx, c->sym, m, b); unsigned lw = (unsigned)(b[0] | b[1] << 8); if (lw == 0x0000 || lw == 0xFFFF || lw == 0xFFFE) { p->tx = before; raw = 1; } }
            if (raw) { if (used > RAWMAX) { dna_rollback(p->S); p->qn = 0; return; } b[0] = b[1] = 0xFF; memcpy(b + 2, p->q, used); fl = 2 + used; israw = 1; }
        }
        put32(b + fl, ((uint32_t)p->epoch << 24) | p->seq); put32(b + fl + 4, p->steps | (plain ? 0x80000000u : 0));
        size_t hd = (b[0] | b[1]) ? 2u : 3u; if (fl > hd) pa_xor(p->s_ks, KEYB, b + fl, b + hd, fl - hd);
        pa_tag(p->s_ks, KEYB, 'f', b, fl + 8, b + fl + 8); f->buf[0] = 1; f->len = 1 + fl + 8 + TAGB;
        if (!israw) p->steps += (uint32_t)((fl - Z8_LOCK) / Z8_STEP);
        if (!special) dna_commit(p->S);
        memmove(p->q, p->q + used, p->qn - used); p->qn -= used; c->st.bytes_out += used;
        f->acked = 0; f->tries = 1; f->sent = now(); c->st.frames_out++; send_data(c, p, f->buf, f->len); p->seq++;
    }
}

static int s_load_genome(pipe_ctx *c, peer *p) {
    if (!p->S) { p->S = calloc(1, sizeof *p->S); if (!p->S || dna_init(p->S, 1)) { free(p->S); p->S = NULL; return -1; } }
    if (!p->s_loaded) { p->s_loaded = 1; if (c->gdir[0]) { char path[300]; gpath(c, p, "out", path, sizeof path); dna_load(p->S, path); } }
    return 0;
}

static void s_rx(pipe_ctx *c, peer *p, const uint8_t *r, ssize_t n) {                    /* a datagram to the sending role */
    if (n < 1) return;
    if (r[0] == 'B' && p->st == 1) {
        uint8_t nn[16]; if (n != 9 + TAGB) return; memcpy(nn, p->s_ns, 8); memcpy(nn + 8, r + 1, 8);
        if (!pa_ok(c->key, c->klen, 'b', nn, 16, r + 9)) return;
        memcpy(p->s_nr, r + 1, 8); pa_session(c->key, c->klen, p->s_ns, p->s_nr, p->s_ks); pa_public(p->s_ns, p->s_nr, p->s_pub);
        if (s_load_genome(c, p)) { s_down(c, p, 5); return; }
        dna_reset_history(p->S); dna_commit(p->S); p->epoch++; s_send_R(c, p); p->st = 2; p->st_t = now(); p->st_tries = 1; c->st.wire_in += (uint64_t)n + 28;
    } else if (r[0] == 'A' && n == 10 + TAGB) {
        if (!pa_ok(p->s_ks, KEYB, 'a', r, 10, r + 10)) return;
        uint32_t ws = get32(r + 1), nx = get32(r + 6);
        if (p->st == 2 && ws == 0xFFFFFFFFu) {
            if (r[5] != 1) { dna_free(p->S); dna_init(p->S, 1); dna_commit(p->S); }          /* the far end did not hold the same genome and started empty: so do we */
            z8_init(&p->tx, p->s_pub, KEYB); ae_link_init(&p->atx, p->s_pub, KEYB, p->epoch); p->seq = p->lo = p->steps = 0; p->srtt = 0; p->rto = 0.4; p->held_n = 0;
            memset(p->inf, 0, WSLOTS * sizeof *p->inf); p->st = 3; c->st.sessions_out++; c->st.wire_in += (uint64_t)n + 28; return;
        }
        if (p->st != 3 || (ws >> 24) != p->epoch || (nx >> 24) != p->epoch) return;
        c->st.wire_in += (uint64_t)n + 28;
        uint32_t q = ws & SEQM, nxs = nx & SEQM;
        if (q >= p->lo && q < p->seq) { inf_t *f = &p->inf[q & WMASK];
            if (r[5] == 1) { if (!f->acked && f->tries == 1) { double sm = now() - f->sent; p->srtt = p->srtt > 0 ? 0.875 * p->srtt + 0.125 * sm : sm; p->rto = 4 * p->srtt > 0.2 ? 4 * p->srtt : 0.2; } f->acked = 1; }
            else f->sent = 0; }                                                          /* refused: sent again at once */
        for (uint32_t k = p->lo; k < nxs && k < p->seq; k++) p->inf[k & WMASK].acked = 1;
        while (p->lo < p->seq && p->inf[p->lo & WMASK].acked) p->lo++;
        tx_pump(c, p);
    }
}

/* ------------------------------------------------------------ the receiving role */
static int r_alloc(peer *p) {
    if (!p->R) { p->R = calloc(1, sizeof *p->R); if (!p->R || dna_init(p->R, 1)) { free(p->R); p->R = NULL; return -1; } }
    if (!p->sl) { p->sl = calloc(WSLOTS, sizeof *p->sl); if (!p->sl) return -1; }
    return 0;
}
static void deliver(pipe_ctx *c, peer *p) {                                              /* whole messages out of the stream */
    size_t at = 0;
    while (p->slen - at >= 2) {
        size_t L = (size_t)(p->stream[at] | p->stream[at + 1] << 8);
        if (L == 0 || L > MSGMAX) { p->broken = 1; p->slen = 0; return; }
        if (p->slen - at < 2 + L) break;
        c->st.msgs_in++; c->st.bytes_in += L; if (c->cb) c->cb(c->user, p->ip, p->stream + at + 2, L);
        at += 2 + L;
    }
    if (at) { memmove(p->stream, p->stream + at, p->slen - at); p->slen -= at; }
}
static void r_rx(pipe_ctx *c, peer *p, const struct sockaddr_in *from, uint8_t *buf, ssize_t n) {
    uint8_t rb[64]; uint8_t *rep = rb + 1; size_t rl = 0; char rlab = 0; rb[0] = 2;
    if (n < 3) return;
    unsigned lw = (unsigned)(buf[0] | buf[1] << 8);
    if (lw == 0x0000 && buf[2] == 'H') {
        if (n != 3 + 8 + TAGB || !pa_ok(c->key, c->klen, 'H', buf, 11, buf + 11)) return;
        if (!(p->r_pend && !memcmp(p->r_ns, buf + 3, 8))) {                              /* the same hello again gets the same answer; a new one gets a new number */
            memcpy(p->r_ns, buf + 3, 8); if (!pa_random(p->r_nr, 8)) return; pa_session(c->key, c->klen, p->r_ns, p->r_nr, p->r_pks); p->r_pend = 1;
        }
        uint8_t nn[16]; memcpy(nn, p->r_ns, 8); memcpy(nn + 8, p->r_nr, 8); rep[0] = 'B'; memcpy(rep + 1, p->r_nr, 8); pa_tag(c->key, c->klen, 'b', nn, 16, rep + 9); rl = 9 + TAGB;
    } else if (lw == 0x0000 && buf[2] == 'R') {
        if (n != 12 + TAGB) return;
        if (p->r_pend && pa_ok(p->r_pks, KEYB, 'R', buf, 12, buf + 12)) {                /* a new session: only under the key of a hello this end answered */
            if (r_alloc(p)) return;
            if (!p->r_loaded) { p->r_loaded = 1; if (c->gdir[0]) { char path[300]; gpath(c, p, "in", path, sizeof path); dna_load(p->R, path); } }
            memcpy(p->r_ks, p->r_pks, KEYB); pa_public(p->r_ns, p->r_nr, p->r_pub); p->r_ks_ok = 1; p->r_pend = 0; memcpy(p->r_lastR, buf + 12, TAGB);
            uint64_t sfp; memcpy(&sfp, buf + 4, 8); p->r_keep = sfp == dna_fingerprint(p->R);
            if (p->r_keep) dna_reset_history(p->R); else { dna_free(p->R); dna_init(p->R, 1); }
            z8_init(&p->base, p->r_pub, KEYB); ae_link_init(&p->arx, p->r_pub, KEYB, buf[3]); dna_commit(p->R); memset(p->sl, 0, WSLOTS * sizeof *p->sl); p->slen = 0; p->bstep = 0; p->next = 0; p->broken = 0; p->repoch = buf[3];
            c->st.sessions_in++;
        } else if (p->r_ks_ok && !memcmp(buf + 12, p->r_lastR, TAGB) && pa_ok(p->r_ks, KEYB, 'R', buf, 12, buf + 12)) { /* the R we already took, again: answered again, nothing changed */
        } else return;
        rep[0] = 'A'; put32(rep + 1, 0xFFFFFFFFu); rep[5] = p->r_keep ? 1 : 2; put32(rep + 6, 0); rl = 10; rlab = 'a';
    } else if (!p->r_ks_ok || n < 3 + TAGB || !pa_ok(p->r_ks, KEYB, 'f', buf, (size_t)n - TAGB, buf + n - TAGB)) {
        return;                                                                          /* no session, or the tag does not verify: dropped unread */
    } else if ((n -= TAGB), n >= 11) {
        size_t bl = (size_t)n - 8; uint32_t ws = get32(buf + bl), stepw = get32(buf + bl + 4), step = stepw & 0x7FFFFFFFu, seq = ws & SEQM; int plain = (int)(stepw >> 31);
        if ((ws >> 24) != p->repoch) return;
        int status = 1; slot_t *sp = &p->sl[seq & WMASK];
        if (seq < p->next || (sp->kind && sp->seq == seq)) status = 1;
        else if (seq - p->next >= WSLOTS) return;
        else {
            sp->kind = 0; sp->plain = 0; sp->seq = seq; sp->step = step;
            if (bl > (lw ? 2u : 3u)) pa_xor(p->r_ks, KEYB, buf + bl, buf + (lw ? 2 : 3), bl - (lw ? 2u : 3u));
            if (lw == 0xFFFF && bl >= 3 && bl - 2 <= MTUB) { sp->rn = (int)bl - 2; memcpy(sp->raw, buf + 2, (size_t)sp->rn); sp->kind = 1; }
            else if (lw == 0xFFFE && bl >= 4 && bl - 2 <= MTUB) { sp->rn = (int)bl - 2; memcpy(sp->raw, buf + 2, (size_t)sp->rn); sp->kind = 3; }
            else if (lw != 0x0000 && lw != 0xFFFF && lw != 0xFFFE && step >= p->bstep && step - p->bstep <= (uint32_t)WSLOTS * Z8D_MAXSTEPS) {
                z8_t tmp = p->base; for (uint32_t d = step - p->bstep; d; d--) ae4_fire(&tmp.R);
                int64_t gap; int m = z8d_rx(&tmp, buf, bl, c->sym, c->bad, &gap); int taken = m > 0 && gap == 0;
                for (int i = 0; i < m && taken; i++) if (c->bad[i] || 0) taken = 0;
                if (taken && m <= MAXSYM) { sp->m = m; memcpy(sp->sym, c->sym, (size_t)m * 2); sp->steps = (int)((bl - Z8_LOCK) / Z8_STEP); sp->plain = (uint8_t)plain; sp->kind = 2; }
            }
            if (!sp->kind) status = 0;
        }
        while (p->sl[p->next & WMASK].kind && p->sl[p->next & WMASK].seq == p->next) {
            slot_t *q = &p->sl[p->next & WMASK]; size_t add = 0; int okap = 1, gen = 1;
            if (q->kind == 1) { size_t u2 = 0; dna_encode(p->R, q->raw, (size_t)q->rn, c->sym, SYMSPEC, &u2); okap = u2 == (size_t)q->rn; add = (size_t)q->rn; memcpy(c->out, q->raw, add); }
            else if (q->kind == 3) { gen = 0; int r = ae_recv(&p->arx, q->raw, (size_t)q->rn, c->out); okap = r >= 0; add = okap ? (size_t)r : 0; }
            else { if (q->plain) { gen = 0; long ub = unpack9(q->sym, q->m, c->out); okap = ub > 0; add = okap ? (size_t)ub : 0; }
                   else { long nb = dna_decode(p->R, q->sym, q->m, c->out); okap = nb >= 0 && nb <= 20000; add = okap ? (size_t)nb : 0; }
                   if (okap && q->step >= p->bstep) { for (uint32_t d = q->step + (uint32_t)q->steps - p->bstep; d; d--) ae4_fire(&p->base.R); p->bstep = q->step + (uint32_t)q->steps; } }
            if (!okap) { DBG("pipe: seq %u kind %d plain %d rn %d m %d -> broken\n", q->seq, q->kind, q->plain, q->rn, q->m); if (gen) dna_rollback(p->R); p->broken = 1; } else if (gen) dna_commit(p->R);
            if (okap && !p->broken) {
                if (p->slen + add > p->scap) { size_t nc = (p->slen + add) * 2 + 4096; uint8_t *ns = realloc(p->stream, nc); if (!ns) { p->broken = 1; goto skip; } p->stream = ns; p->scap = nc; }
                memcpy(p->stream + p->slen, c->out, add); p->slen += add; deliver(c, p);
            }
          skip:
            q->kind = 0; p->next++;
        }
        rep[0] = 'A'; put32(rep + 1, ws); rep[5] = (uint8_t)status; put32(rep + 6, ((uint32_t)p->repoch << 24) | p->next); rl = 10; rlab = 'a'; c->st.frames_in++;
    } else return;
    if (rl && rlab) { pa_tag(p->r_ks, KEYB, rlab, rep, rl, rep + rl); rl += TAGB; }
    if (rl) { sendto(c->fd, rb, rl + 1, 0, (const struct sockaddr *)from, sizeof *from); c->st.wire_out += rl + 1 + 28; }
}

/* ------------------------------------------------------------ the public calls */
pipe_ctx *pipe_new(const char *bind_ip, int port, const uint8_t *key, size_t klen, const char *genome_dir, pipe_msg_cb cb, void *user) {
    if (!key || klen == 0 || klen > 256) return NULL;
    pipe_ctx *c = calloc(1, sizeof *c); if (!c) return NULL;
    c->fd = socket(AF_INET, SOCK_DGRAM, 0); if (c->fd < 0) { free(c); return NULL; }
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (bind_ip && *bind_ip) { if (inet_pton(AF_INET, bind_ip, &a.sin_addr) != 1) { close(c->fd); free(c); return NULL; } } else a.sin_addr.s_addr = htonl(INADDR_ANY);
    int rb = 4 << 20; setsockopt(c->fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    if (bind(c->fd, (struct sockaddr *)&a, sizeof a)) { close(c->fd); free(c); return NULL; }
    memcpy(c->key, key, klen); c->klen = klen; if (genome_dir) snprintf(c->gdir, sizeof c->gdir, "%s", genome_dir);
    c->cb = cb; c->user = user; c->W = 32; c->limit = 1u << 22; c->imp_r = 88172645463325252ULL;
    pthread_mutexattr_t at; pthread_mutexattr_init(&at); pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(&c->mx, &at);
    return c;
}
int pipe_fd(const pipe_ctx *c) { return c ? c->fd : -1; }
int pipe_add_peer(pipe_ctx *c, uint32_t ip, int port) {
    if (!c || c->np >= MAXPEERS) return -1;
    pthread_mutex_lock(&c->mx);
    peer *p = find(c, ip);
    if (!p) {
        p = calloc(1, sizeof *p); if (!p) { pthread_mutex_unlock(&c->mx); return -1; }
        p->inf = calloc(WSLOTS, sizeof *p->inf); p->q = malloc(QMAX);
        if (!p->inf || !p->q) { free(p->inf); free(p->q); free(p); pthread_mutex_unlock(&c->mx); return -1; }
        p->ip = ip; p->rto = 0.4; c->peers[c->np++] = p;
    }
    memset(&p->addr, 0, sizeof p->addr); p->addr.sin_family = AF_INET; p->addr.sin_addr.s_addr = ip; p->addr.sin_port = htons((uint16_t)port); p->used = 1;
    pthread_mutex_unlock(&c->mx); return 0;
}
int pipe_add_peer_rx(pipe_ctx *c, uint32_t ip) {                          /* accept this address's sessions, never start one toward it (a peer behind NAT) */
    if (!c || c->np >= MAXPEERS) return -1;
    if (pipe_add_peer(c, ip, 9)) return -1;
    pthread_mutex_lock(&c->mx); peer *p = find(c, ip); if (p) p->rxonly = 1; pthread_mutex_unlock(&c->mx); return 0;
}
int pipe_up(pipe_ctx *c, uint32_t ip) {
    if (!c) return 0;
    pthread_mutex_lock(&c->mx); peer *p = find(c, ip); int u = p && p->st == 3 && p->seq < c->limit; pthread_mutex_unlock(&c->mx); return u;
}
int pipe_send(pipe_ctx *c, uint32_t ip, const uint8_t *msg, size_t len) {
    if (!c || !msg || len == 0 || len > MSGMAX) return -1;
    pthread_mutex_lock(&c->mx); peer *p = find(c, ip); int rc = -1;
    if (p && p->st == 3 && p->seq < c->limit && p->qn + 2 + len <= QMAX) {
        p->q[p->qn++] = (uint8_t)len; p->q[p->qn++] = (uint8_t)(len >> 8); memcpy(p->q + p->qn, msg, len); p->qn += len; c->st.msgs_out++; rc = 0; tx_pump(c, p);
    }
    pthread_mutex_unlock(&c->mx); return rc;
}
static void timers(pipe_ctx *c, peer *p) {
    double t = now();
    if (p->rxonly) return;
    if (p->st == 0) { if (t >= p->next_try) s_start(c, p); if (p->st == 1) return; }
    else if (p->st == 1 || p->st == 2) {
        if (t - p->st_t > 1.0) { if (++p->st_tries > 6) { s_down(c, p, 5); return; } p->st_t = t; if (p->st == 1) { uint8_t m[1 + 11 + TAGB]; m[0] = 1; m[1] = m[2] = 0; m[3] = 'H'; memcpy(m + 4, p->s_ns, 8); pa_tag(c->key, c->klen, 'H', m + 1, 11, m + 12); raw_send(c, &p->addr, m, sizeof m); } else s_send_R(c, p); }
    } else if (p->st == 3) {
        for (uint32_t q = p->lo; q < p->seq; q++) { inf_t *f = &p->inf[q & WMASK];
            if (!f->acked && t - f->sent > p->rto) { if (++f->tries > 60) { s_down(c, p, 1); return; } f->sent = t; c->st.resends++; send_data(c, p, f->buf, f->len); } }
        if (p->seq >= c->limit && p->lo == p->seq && p->qn == 0) { p->st = 0; p->next_try = 0; s_start(c, p); }        /* the session is worn out and drained: a fresh key, the genome kept */
        else tx_pump(c, p);
    }
}
void pipe_run(pipe_ctx *c, int timeout_ms) {
    if (!c) return;
    struct pollfd pf = { c->fd, POLLIN, 0 }; poll(&pf, 1, c->imp_delay > 0 && timeout_ms > 1 ? 1 : timeout_ms);
    pthread_mutex_lock(&c->mx);
    if (c->dq_n) dly_flush(c);
    for (int k = 0; k < 256; k++) {
        struct sockaddr_in from; socklen_t fl = sizeof from; ssize_t n = recvfrom(c->fd, c->dg, sizeof c->dg, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n < 0) break;
        peer *p = n >= 2 ? find(c, from.sin_addr.s_addr) : NULL; if (!p) { c->st.rejected++; continue; }   /* not a peer: dropped unread */
        if (c->dg[0] == 1) r_rx(c, p, &from, c->dg + 1, n - 1); else if (c->dg[0] == 2) s_rx(c, p, c->dg + 1, n - 1); else c->st.rejected++;
    }
    for (int i = 0; i < c->np; i++) timers(c, c->peers[i]);
    if (c->dq_n) dly_flush(c);
    pthread_mutex_unlock(&c->mx);
}
void pipe_save(pipe_ctx *c) {
    if (!c || !c->gdir[0]) return;
    pthread_mutex_lock(&c->mx);
    for (int i = 0; i < c->np; i++) { peer *p = c->peers[i]; char path[300];
        if (p->S && p->s_loaded) { gpath(c, p, "out", path, sizeof path); dna_save(p->S, path); }
        if (p->R && p->r_loaded) { gpath(c, p, "in", path, sizeof path); dna_save(p->R, path); } }
    pthread_mutex_unlock(&c->mx);
}
void pipe_free(pipe_ctx *c) {
    if (!c) return;
    pipe_save(c);
    for (int i = 0; i < c->np; i++) { peer *p = c->peers[i]; if (p->S) { dna_free(p->S); free(p->S); } if (p->R) { dna_free(p->R); free(p->R); } free(p->sl); free(p->stream); free(p->inf); free(p->q); free(p); }
    close(c->fd); pthread_mutex_destroy(&c->mx); free(c->dq); free(c);
}
void pipe_stats_get(const pipe_ctx *c, pipe_stats *s) { if (c && s) *s = c->st; }
void pipe_set_impair(pipe_ctx *c, int loss, int swap, int dup) { if (c) { c->imp_loss = loss; c->imp_swap = swap; c->imp_dup = dup; } }
void pipe_set_delay(pipe_ctx *c, int delay_ms, int jitter_ms) { if (c) { c->imp_delay = delay_ms < 0 ? 0 : delay_ms; c->imp_jit = jitter_ms < 0 ? 0 : jitter_ms; } }
void pipe_set_limits(pipe_ctx *c, uint32_t frames, int window) { if (!c) return; if (frames >= 8 && frames <= HARDSEQ) c->limit = frames; if (window >= 1 && window <= 512) c->W = window; }
void pipe_set_codec(pipe_ctx *c, int codec) { c->codec = codec >= PIPE_CODEC_HYBRID && codec <= PIPE_CODEC_WAVE ? codec : PIPE_CODEC_HYBRID; }
int pipe_codec_by_name(const char *n) {
    if (!n || !*n || !strcmp(n, "hybrid")) return PIPE_CODEC_HYBRID;
    if (!strcmp(n, "plain")) return PIPE_CODEC_PLAIN;
    if (!strcmp(n, "spiral8")) return PIPE_CODEC_SPIRAL8;
    if (!strcmp(n, "wave")) return PIPE_CODEC_WAVE;
    return -1;
}
