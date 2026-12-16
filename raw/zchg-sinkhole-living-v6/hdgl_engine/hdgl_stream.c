/* hdgl_stream.c - see hdgl_stream.h. */
#define _POSIX_C_SOURCE 200809L
#include "hdgl_stream.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

/* ------------------------------------------------------------------ clock */

void hdgl_clock_init(hdgl_clock_t *c) {
    memset(c, 0, sizeof *c);
    c->cycle[0] = 3;
    c->period = 1;
    for (;;) {
        uint64_t nxt = hdgl_trace_next(c->cycle[c->period - 1]);
        if (nxt == c->cycle[0] || c->period == HDGL_PERIOD_MAX) break;
        c->cycle[c->period++] = nxt;
    }
    for (int k = 0; k < HDGL_ORBIT_N; k++) {
        hdgl_xi_t p;
        hdgl_orbit_point((size_t)k, &p);
        c->points[k][0] = (int32_t)p.a; c->points[k][1] = (int32_t)p.b;
    }
    c->span = (int64_t)c->period * HDGL_ORBIT_N;
}

int hdgl_clock_point_index(const hdgl_clock_t *c, int32_t a, int32_t b) {
    for (int k = 0; k < HDGL_ORBIT_N; k++)
        if (c->points[k][0] == a && c->points[k][1] == b) return k;
    return -1;
}

static int64_t mod64(int64_t a, int64_t m) { int64_t r = a % m; return r < 0 ? r + m : r; }
static int64_t floordiv(int64_t a, int64_t m) { return (a - mod64(a, m)) / m; }

uint64_t hdgl_clock_s(const hdgl_clock_t *c, int64_t k) { return c->cycle[mod64(k, c->period)]; }

void hdgl_clock_point(const hdgl_clock_t *c, int64_t k, int32_t *a, int32_t *b) {
    int i = (int)mod64(floordiv(k, c->period), HDGL_ORBIT_N);
    *a = c->points[i][0]; *b = c->points[i][1];
}

bool hdgl_clock_place(const hdgl_clock_t *c, int32_t a, int32_t b, uint64_t s, int64_t near, int64_t *k) {
    int idx = hdgl_clock_point_index(c, a, b), r = -1;
    for (int i = 0; i < c->period; i++) if (c->cycle[i] == s) { r = i; break; }
    if (idx < 0 || r < 0) return false;
    int64_t base = (int64_t)idx * c->period + r;
    *k = base + floordiv(near - base + c->span / 2, c->span) * c->span;
    return true;
}

/* ------------------------------------------------------------------ table */

static void lru_unlink(hdgl_table_t *t, int s) {
    if (t->prev[s] >= 0) t->next[t->prev[s]] = t->next[s]; else t->head = t->next[s];
    if (t->next[s] >= 0) t->prev[t->next[s]] = t->prev[s]; else t->tail = t->prev[s];
}
static void lru_append(hdgl_table_t *t, int s) {
    t->prev[s] = t->tail; t->next[s] = -1;
    if (t->tail >= 0) t->next[t->tail] = (int16_t)s; else t->head = (int16_t)s;
    t->tail = (int16_t)s;
}
static void table_touch(hdgl_table_t *t, int s) { lru_unlink(t, s); lru_append(t, s); }
static int table_admit(hdgl_table_t *t, int32_t structure) {
    int s = t->head;
    t->slot_of[t->slot[s]] = -1;
    t->slot[s] = structure;
    t->slot_of[structure] = (int16_t)s;
    table_touch(t, s);
    return s;
}

static int table_init(hdgl_table_t *t, const hdgl_clock_t *c, const hdgl_library_t *lib) {
    t->slot_of = malloc((lib->count ? lib->count : 1) * sizeof *t->slot_of);
    uint8_t *taken = calloc(lib->count ? lib->count : 1, 1);
    if (!t->slot_of || !taken) { free(taken); return -1; }
    for (uint32_t i = 0; i < lib->count; i++) t->slot_of[i] = -1;
    for (int s = 0; s < HDGL_ORBIT_N; s++) t->slot[s] = -1;
    /* a structure whose H(1) lies on the orbit sits at its own coordinate */
    for (uint32_t i = 0; i < lib->count; i++) {
        if (lib->coord[i][0] == 0 && lib->coord[i][1] == 0) continue;
        int s = hdgl_clock_point_index(c, lib->coord[i][0], lib->coord[i][1]);
        if (s >= 0 && t->slot[s] < 0) { t->slot[s] = (int32_t)i; taken[i] = 1; }
    }
    uint32_t next = 0;
    for (int s = 0; s < HDGL_ORBIT_N; s++) {
        if (t->slot[s] >= 0) continue;
        while (next < lib->count && taken[next]) next++;
        if (next < lib->count) { t->slot[s] = (int32_t)next; taken[next++] = 1; }
    }
    free(taken);
    t->head = t->tail = -1;
    for (int s = 0; s < HDGL_ORBIT_N; s++)
        if (t->slot[s] >= 0) { t->slot_of[t->slot[s]] = (int16_t)s; lru_append(t, s); }
    return t->head >= 0 && t->slot[HDGL_ORBIT_N - 1] >= 0 ? 0 : -1;   /* needs >= 182 structures */
}

/* ---------------------------------------------------------------- encoder */

int hdgl_encoder_init(hdgl_encoder_t *e, const hdgl_library_t *lib) {
    memset(e, 0, sizeof *e);
    e->lib = lib;
    hdgl_clock_init(&e->clock);
    return table_init(&e->table, &e->clock, lib);
}

void hdgl_encoder_free(hdgl_encoder_t *e) { free(e->table.slot_of); e->table.slot_of = NULL; }

void hdgl_encode(hdgl_encoder_t *e, const uint8_t tick[HDGL_TICK_BYTES], hdgl_item_t *out) {
    memset(out, 0, sizeof *out);
    out->k = e->k++;
    long i = hdgl_library_find_tick(e->lib, tick);
    hdgl_clock_point(&e->clock, out->k, &out->a, &out->b);
    if (i < 0) {
        out->mode = HDGL_MODE_FULL7;
        memcpy(out->tick, tick, HDGL_TICK_BYTES);
    } else {
        int s = e->table.slot_of[i];
        if (s >= 0 && out->k % HDGL_BATCH != 0) {     /* a datagram's first tick locates it */
            table_touch(&e->table, s);
            out->mode = HDGL_MODE_LIBHIT;
            out->a = e->clock.points[s][0]; out->b = e->clock.points[s][1];
        } else {
            if (s >= 0) table_touch(&e->table, s); else table_admit(&e->table, (int32_t)i);
            out->mode = HDGL_MODE_SPARSE;
            out->ref = e->lib->number[i];
        }
    }
    e->counts[out->mode == HDGL_MODE_LIBHIT ? 0 : out->mode == HDGL_MODE_FULL7 ? 1 : 2]++;
}

size_t hdgl_pack_items(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap) {
    hdgl_xi_t pts[HDGL_BATCH];
    uint8_t modes[HDGL_BATCH];
    hdgl_ladder_tick_t ticks[HDGL_BATCH];
    uint32_t refs[HDGL_BATCH];
    if (n > HDGL_BATCH) n = HDGL_BATCH;
    for (size_t j = 0; j < n; j++) {
        pts[j].a = items[j].a; pts[j].b = items[j].b; pts[j].s = hdgl_clock_s(c, items[j].k);
        modes[j] = items[j].mode;
        memcpy(&ticks[j], items[j].tick, HDGL_TICK_BYTES);
        refs[j] = items[j].ref;
    }
    return hdgl_pack_batch_ex(dg, cap, pts, modes, ticks, refs, n);
}

/* ---------------------------------------------------------------- decoder */

int hdgl_decoder_init(hdgl_decoder_t *d, const hdgl_library_t *lib, hdgl_emit_fn emit, void *ctx) {
    memset(d, 0, sizeof *d);
    d->lib = lib; d->emit = emit; d->emit_ctx = ctx;
    d->high_k = -1;
    hdgl_clock_init(&d->clock);
    d->pending = malloc(HDGL_RING * sizeof *d->pending);
    if (!d->pending) return -1;
    for (int i = 0; i < HDGL_RING; i++) d->pending[i].k = -1;
    return table_init(&d->table, &d->clock, lib);
}

void hdgl_decoder_free(hdgl_decoder_t *d) {
    free(d->pending); free(d->table.slot_of);
    d->pending = NULL; d->table.slot_of = NULL;
}

static void apply(hdgl_decoder_t *d) {
    for (;;) {
        hdgl_item_t *it = &d->pending[d->next_k % HDGL_RING];
        if (it->k != d->next_k) return;
        if (it->mode == HDGL_MODE_FULL7) {
            d->emit(d->emit_ctx, it->tick);
        } else if (it->mode == HDGL_MODE_SPARSE) {
            long i = hdgl_library_find_number(d->lib, it->ref);
            int s = d->table.slot_of[i];
            if (s >= 0) table_touch(&d->table, s); else table_admit(&d->table, (int32_t)i);
            d->emit(d->emit_ctx, d->lib->tick[i]);
        } else {
            int s = hdgl_clock_point_index(&d->clock, it->a, it->b);
            table_touch(&d->table, s);
            d->emit(d->emit_ctx, d->lib->tick[d->table.slot[s]]);
        }
        it->k = -1;
        d->next_k++;
        d->applied++;
    }
}

bool hdgl_decode(hdgl_decoder_t *d, const uint8_t *dg, size_t len) {
    hdgl_xi_t pts[HDGL_BATCH];
    uint8_t modes[HDGL_BATCH];
    hdgl_ladder_tick_t ticks[HDGL_BATCH];
    uint32_t refs[HDGL_BATCH];
    long got = hdgl_unpack_batch(dg, len, pts, modes, ticks, refs, HDGL_BATCH);   /* ORACLE gate */
    int64_t k0;
    if (got <= 0 || (modes[0] != HDGL_MODE_FULL7 && modes[0] != HDGL_MODE_SPARSE) ||
        !hdgl_clock_place(&d->clock, (int32_t)pts[0].a, (int32_t)pts[0].b, pts[0].s, d->next_k, &k0)) {
        d->rejected++;
        return false;
    }
    for (long j = 0; j < got; j++) {
        int64_t k = k0 + j;
        int32_t ca, cb;
        if (pts[j].s != hdgl_clock_s(&d->clock, k)) goto refuse;                 /* off the chain */
        if (j) {
            uint64_t back = hdgl_trace_prev(pts[j].s);                           /* Yin^-1 */
            if (back != pts[j - 1].s && back != HDGL_MERSENNE_61 - pts[j - 1].s) goto refuse;
        }
        hdgl_clock_point(&d->clock, k, &ca, &cb);
        switch (modes[j]) {
        case HDGL_MODE_LIBHIT:
            if (hdgl_clock_point_index(&d->clock, (int32_t)pts[j].a, (int32_t)pts[j].b) < 0) goto refuse;
            break;
        case HDGL_MODE_SPARSE:
            if (hdgl_library_find_number(d->lib, refs[j]) < 0) goto refuse;
            /* fall through */
        case HDGL_MODE_FULL7:
            if (pts[j].a != ca || pts[j].b != cb) goto refuse;                   /* clock point */
            break;
        default:
            goto refuse;                                                         /* Mode 3: undefined */
        }
    }
    for (long j = 0; j < got; j++) {
        int64_t k = k0 + j;
        hdgl_item_t *it = &d->pending[k % HDGL_RING];
        if (k < d->next_k || k >= d->next_k + HDGL_RING || it->k == k) continue;
        it->k = k; it->mode = modes[j]; it->a = (int32_t)pts[j].a; it->b = (int32_t)pts[j].b;
        it->ref = refs[j];
        if (modes[j] == HDGL_MODE_FULL7) memcpy(it->tick, &ticks[j], HDGL_TICK_BYTES);
        if (k > d->high_k) d->high_k = k;
    }
    apply(d);
    return true;
refuse:
    d->rejected++;
    return false;
}

size_t hdgl_decoder_missing(const hdgl_decoder_t *d, int64_t *out, size_t max) {
    size_t n = 0;
    for (int64_t k = d->next_k; k < d->high_k && n < max; k++)
        if (d->pending[k % HDGL_RING].k != k) out[n++] = k;
    return n;
}

/* --------------------------------------------------------------- sessions */

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

static void send_all(int fd, const void *buf, size_t len, const struct sockaddr_in *to) {
    for (;;) {
        if (sendto(fd, buf, len, 0, (const struct sockaddr *)to, sizeof *to) >= 0) return;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS && errno != EINTR) return;
        struct pollfd p = { fd, POLLOUT, 0 };
        poll(&p, 1, 1);
    }
}

static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static uint64_t get_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

typedef struct {
    int fd;
    const struct sockaddr_in *dest;
    hdgl_encoder_t enc;
    hdgl_item_t *ring;
    int64_t encoded, acked;
    hdgl_tx_stats_t *st;
} tx_t;

static void tx_send_from(tx_t *t, int64_t start) {
    if (start < 0 || start >= t->encoded || start < t->encoded - HDGL_RING + HDGL_BATCH) return;
    hdgl_item_t batch[HDGL_BATCH];
    size_t n = 0;
    for (int64_t k = start; k < t->encoded && n < HDGL_BATCH; k++) batch[n++] = t->ring[k % HDGL_RING];
    uint8_t dg[HDGL_DATAGRAM_MAX];
    size_t len = hdgl_pack_items(&t->enc.clock, batch, n, dg, sizeof dg);
    send_all(t->fd, dg, len, t->dest);
    t->st->datagrams++; t->st->wire_bytes += len + 28;
    t->st->resent += n;
}

static bool tx_serve(tx_t *t) {
    bool done = false;
    uint8_t msg[1 + 8 * 256];
    for (;;) {
        ssize_t r = recv(t->fd, msg, sizeof msg, 0);
        if (r <= 0) return done;
        if (msg[0] == 'D') {
            done = true;
        } else if (msg[0] == 'A' && r >= 9) {
            int64_t a = (int64_t)get_u64(msg + 1);
            if (a > t->acked) t->acked = a;
        } else if (msg[0] == 'N') {
            int64_t last = -1;
            for (ssize_t o = 1; o + 8 <= r; o += 8) {                 /* resend whole datagrams */
                int64_t k = (int64_t)get_u64(msg + o), start = k - k % HDGL_BATCH;
                if (start != last) tx_send_from(t, start);
                last = start;
            }
        } else if (msg[0] == 'T' && r >= 9) {
            int64_t k = (int64_t)get_u64(msg + 1);
            for (int64_t s = k - k % HDGL_BATCH; s < t->encoded; s += HDGL_BATCH) tx_send_from(t, s);
        }
    }
}

int hdgl_tx_run(int fd, const struct sockaddr_in *dest, const hdgl_library_t *lib,
                hdgl_source_fn src, void *src_ctx, unsigned withhold_every, hdgl_tx_stats_t *st) {
    tx_t t = { .fd = fd, .dest = dest, .st = st };
    memset(st, 0, sizeof *st);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    t.ring = malloc(HDGL_RING * sizeof *t.ring);
    if (!t.ring || hdgl_encoder_init(&t.enc, lib) != 0) { free(t.ring); return -1; }
    const int64_t window = t.enc.clock.span / 2 - 4 * HDGL_BATCH;   /* stays placeable */
    uint8_t tick[HDGL_TICK_BYTES], dg[HDGL_DATAGRAM_MAX];
    hdgl_item_t batch[HDGL_BATCH];
    size_t nb = 0;
    uint64_t first_sends = 0;
    double t0 = now();
    bool more = true;
    while (more) {
        more = src(src_ctx, tick);
        if (more) {
            while (t.encoded - t.acked >= window) {
                tx_serve(&t);
                struct pollfd p = { fd, POLLIN, 0 };
                poll(&p, 1, 1);
            }
            hdgl_encode(&t.enc, tick, &batch[nb]);
            t.ring[batch[nb].k % HDGL_RING] = batch[nb];
            t.encoded++; nb++;
        }
        if (nb == HDGL_BATCH || (!more && nb)) {
            size_t len = hdgl_pack_items(&t.enc.clock, batch, nb, dg, sizeof dg);
            first_sends++;
            if (withhold_every && first_sends % withhold_every == 0) {
                st->withheld += nb;                                   /* never sent the first time */
            } else {
                send_all(fd, dg, len, dest);
                st->datagrams++; st->wire_bytes += len + 28;
            }
            nb = 0;
            if (first_sends % 64 == 0) tx_serve(&t);
        }
    }
    uint8_t fin[9] = { 'F' };
    put_u64(fin + 1, (uint64_t)t.encoded);
    double last_fin = 0;
    for (;;) {
        if (now() - last_fin > 0.02) { send_all(fd, fin, sizeof fin, dest); last_fin = now(); }
        if (tx_serve(&t)) break;
        struct pollfd p = { fd, POLLIN, 0 };
        poll(&p, 1, 5);
    }
    st->seconds = now() - t0;
    st->ticks = (uint64_t)t.encoded;
    memcpy(st->counts, t.enc.counts, sizeof st->counts);
    hdgl_encoder_free(&t.enc);
    free(t.ring);
    return 0;
}

int hdgl_rx_run(int fd, const hdgl_library_t *lib, hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st) {
    hdgl_decoder_t d;
    memset(st, 0, sizeof *st);
    if (hdgl_decoder_init(&d, lib, emit, emit_ctx) != 0) return -1;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    struct sockaddr_in peer;
    bool have_peer = false;
    int64_t count = -1;
    double t_first = 0, last_rx = now(), last_ack = 0, last_nack = 0;
    uint8_t buf[HDGL_DATAGRAM_MAX + 64], msg[1 + 8 * 128];
    int64_t lost[128];
    while (count < 0 || d.next_k < count) {
        struct pollfd p = { fd, POLLIN, 0 };
        poll(&p, 1, 5);
        for (;;) {
            socklen_t sl = sizeof peer;
            struct sockaddr_in from;
            ssize_t r = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &sl);
            if (r < 0) break;
            if (!have_peer) { peer = from; have_peer = true; t_first = now(); }
            if (r <= 9) {
                if (buf[0] == 'F' && r == 9) count = (int64_t)get_u64(buf + 1);
                continue;
            }
            last_rx = now();                                          /* data only: 'F' repeats */
            hdgl_decode(&d, buf, (size_t)r);
        }
        if (!have_peer) continue;
        double t = now();
        if (t - last_ack > 0.005) {
            msg[0] = 'A'; put_u64(msg + 1, (uint64_t)d.next_k);
            send_all(fd, msg, 9, &peer);
            last_ack = t;
        }
        if (d.high_k >= d.next_k && t - last_nack > 0.004) {
            size_t n = hdgl_decoder_missing(&d, lost, 128);
            if (n) {
                msg[0] = 'N';
                for (size_t i = 0; i < n; i++) put_u64(msg + 1 + 8 * i, (uint64_t)lost[i]);
                send_all(fd, msg, 1 + 8 * n, &peer);
                st->asked += n;
            }
            last_nack = t;
        }
        if ((count < 0 || d.high_k + 1 < count) && t - last_rx > 0.05 && t - last_nack > 0.05) {
            msg[0] = 'T'; put_u64(msg + 1, (uint64_t)(d.high_k + 1));      /* the tail went missing */
            send_all(fd, msg, 9, &peer);
            last_nack = t;
        }
    }
    st->seconds = now() - t_first;
    for (int i = 0; i < 5; i++) send_all(fd, "D", 1, &peer);
    st->ticks = d.applied;
    st->rejected = d.rejected;
    hdgl_decoder_free(&d);
    return 0;
}
