/* hdgl_stream.c - see hdgl_stream.h. */
#define _GNU_SOURCE                 /* sendmmsg / recvmmsg */
#include "hdgl_stream.h"
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <math.h>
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
    for (int i = 0; i < 512; i++) c->point_hash[i] = -1;
    for (int k = 0; k < HDGL_ORBIT_N; k++) {
        uint32_t h = ((uint32_t)c->points[k][0] * 2654435761u ^ (uint32_t)c->points[k][1] * 40503u) & 511u;
        while (c->point_hash[h] >= 0) h = (h + 1) & 511u;
        c->point_hash[h] = (int16_t)k;
    }
}

int hdgl_clock_point_index(const hdgl_clock_t *c, int32_t a, int32_t b) {
    uint32_t h = ((uint32_t)a * 2654435761u ^ (uint32_t)b * 40503u) & 511u;
    for (; c->point_hash[h] >= 0; h = (h + 1) & 511u) {
        int k = c->point_hash[h];
        if (c->points[k][0] == a && c->points[k][1] == b) return k;
    }
    return -1;
}

static int64_t mod64(int64_t a, int64_t m) { int64_t r = a % m; return r < 0 ? r + m : r; }
static int64_t floordiv(int64_t a, int64_t m) { return (a - mod64(a, m)) / m; }

uint64_t hdgl_clock_s(const hdgl_clock_t *c, int64_t k) { return c->cycle[mod64(k, c->period)]; }

void hdgl_clock_point(const hdgl_clock_t *c, int64_t k, int32_t *a, int32_t *b) {
    /* a datagram's second tick carries the slow hand: (k div span) mod 182 */
    int i = (int)(mod64(k, HDGL_BATCH) == 1 ? mod64(floordiv(k, c->span), HDGL_ORBIT_N)
                                            : mod64(floordiv(k, c->period), HDGL_ORBIT_N));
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

bool hdgl_clock_place2(const hdgl_clock_t *c, int32_t a0, int32_t b0, uint64_t s0, int32_t a1, int32_t b1,
                       int64_t near, int64_t *k) {
    int64_t k0;
    int q = hdgl_clock_point_index(c, a1, b1);
    if (q < 0 || !hdgl_clock_place(c, a0, b0, s0, 0, &k0)) return false;
    int64_t big = c->span * HDGL_ORBIT_N;                   /* 1,987,440 epochs */
    int64_t x = (int64_t)q * c->span + mod64(k0 + 1, c->span);   /* k0 + 1, mod big */
    int64_t base = x - 1;
    *k = base + floordiv(near - base + big / 2, big) * big;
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

/* ---------------------------------------------------------------- cascade */

/* Two ladders in cascade (library_first.py: LP x HP => band-pass): the
 * transfer functions multiply, so with tick = (base^k |H(jw_k)|, k*GA +
 * arg H(jw_k)) the cascade's tick is amp_i*amp_j/base^k and
 * d_i + d_j - k*GA (mod 2pi). Both ends compute it the same way. */
void hdgl_cascade(const uint8_t ti[HDGL_TICK_BYTES], const uint8_t tj[HDGL_TICK_BYTES], uint8_t out[HDGL_TICK_BYTES]) {
    static double basek[7], gak[7];
    static int ready;
    if (!ready) {
        const double phi = (1.0 + sqrt(5.0)) / 2.0, base = sqrt(phi) * pow(0.92, phi);
        for (int k = 0; k < 7; k++) { basek[k] = pow(base, k); gak[k] = k * (2.0 * 3.14159265358979323846 / (phi * phi)); }
        ready = 1;
    }
    float a[14], b[14], v[14];
    memcpy(a, ti, sizeof a); memcpy(b, tj, sizeof b);
    for (int k = 0; k < 7; k++) {
        v[k] = (float)((double)a[k] * (double)b[k] / basek[k]);
        double d = fmod((double)a[7 + k] + (double)b[7 + k] - gak[k], 2.0 * 3.14159265358979323846);
        if (d < 0) d += 2.0 * 3.14159265358979323846;
        v[7 + k] = (float)d;
    }
    memcpy(out, v, sizeof v);
}

/* A novel tick that is the cascade of two of the 16 most recently used
 * structures (the tracker idea of combo_match.py): which slots? */
static bool find_dual(const hdgl_table_t *t, const hdgl_library_t *lib, const uint8_t tick[HDGL_TICK_BYTES],
                      int *sx, int *sy) {
    int mru[16], n = 0;
    for (int s = t->tail; s >= 0 && n < 16; s = t->prev[s]) mru[n++] = s;
    float target, ax, ay;
    memcpy(&target, tick, 4);
    uint8_t c[HDGL_TICK_BYTES];
    for (int x = 0; x < n; x++) {
        memcpy(&ax, lib->tick[t->slot[mru[x]]], 4);
        for (int y = x; y < n; y++) {
            memcpy(&ay, lib->tick[t->slot[mru[y]]], 4);
            if ((float)((double)ax * (double)ay) != target) continue;          /* rung 0 first: cheap */
            hdgl_cascade(lib->tick[t->slot[mru[x]]], lib->tick[t->slot[mru[y]]], c);
            if (memcmp(c, tick, HDGL_TICK_BYTES) == 0) { *sx = mru[x]; *sy = mru[y]; return true; }
        }
    }
    return false;
}

/* What a tick folds into its trace: the mix of its payload words, then of
 * its mode, a and b (each with its own golden coefficient). So Modes 2 and 3
 * (same 4 bytes) differ, and a Mode 0 coordinate flipped onto another orbit
 * point (as (-1, 2) -> (-1, 0)) still leaves the chain. */
static uint64_t tick_mix(uint8_t mode, int32_t a, int32_t b, const void *tick, const uint32_t *ref) {
    uint32_t w[17];
    size_t n = mode == HDGL_MODE_FULL7 ? 14 : mode == HDGL_MODE_LIBHIT ? 0 : 1;
    memcpy(w, mode == HDGL_MODE_FULL7 ? tick : (const void *)ref, 4 * n);
    for (size_t i = n; i < 14; i++) w[i] = 0;
    w[14] = mode; memcpy(&w[15], &a, 4); memcpy(&w[16], &b, 4);
    return hdgl_payload_mix(w, 17);
}

/* ---------------------------------------------------------------- encoder */

static bool s_too_big(uint32_t number) { return number >= HDGL_LATTICE_FLAG; }   /* compact: 3 B numbers */

static bool sparse_ok(const hdgl_library_t *lib, uint32_t ref) {
    if (ref & HDGL_LATTICE_FLAG) return ref < (HDGL_LATTICE_FLAG << 1) && (ref & ~HDGL_LATTICE_FLAG) < lib->lat_count;
    return hdgl_library_find_number(lib, ref) >= 0;
}

int hdgl_encoder_init(hdgl_encoder_t *e, const hdgl_library_t *lib) {
    memset(e, 0, sizeof *e);
    e->lib = lib;
    e->compact = hdgl_wire_compact;
    hdgl_clock_init(&e->clock);
    return table_init(&e->table, &e->clock, lib);
}

void hdgl_encoder_free(hdgl_encoder_t *e) { free(e->table.slot_of); e->table.slot_of = NULL; }

void hdgl_encode(hdgl_encoder_t *e, const uint8_t tick[HDGL_TICK_BYTES], hdgl_item_t *out) {
    memset(out, 0, sizeof *out);
    out->k = e->k++;
    long i = hdgl_library_find_tick(e->lib, tick);
    hdgl_clock_point(&e->clock, out->k, &out->a, &out->b);
    int sx, sy;
    if (i < 0 && find_dual(&e->table, e->lib, tick, &sx, &sy)) {
        table_touch(&e->table, sx); table_touch(&e->table, sy);
        out->mode = HDGL_MODE_DUAL;
        out->ref = ((uint32_t)sx << 16) | (uint32_t)sy;
    } else if (i < 0 && (sx = (int)hdgl_lattice_find_tick(e->lib, tick)) >= 0) {
        out->mode = HDGL_MODE_SPARSE;                  /* a point of the emergent lattice */
        out->ref = HDGL_LATTICE_FLAG | (uint32_t)sx;
    } else if (i < 0 || s_too_big(e->lib->number[i])) {
        out->mode = HDGL_MODE_FULL7;
        memcpy(out->tick, tick, HDGL_TICK_BYTES);
    } else {
        int s = e->table.slot_of[i];
        if (s >= 0 && (e->compact || out->k % HDGL_BATCH > 1)) {   /* else the first two ticks locate it */
            table_touch(&e->table, s);
            out->mode = HDGL_MODE_LIBHIT;
            out->a = e->clock.points[s][0]; out->b = e->clock.points[s][1];
        } else {
            if (s >= 0) table_touch(&e->table, s); else table_admit(&e->table, (int32_t)i);
            out->mode = HDGL_MODE_SPARSE;
            out->ref = e->lib->number[i];
        }
    }
    e->counts[out->mode]++;
}

size_t hdgl_pack_items(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap) {
    hdgl_xi_t pts[HDGL_BATCH];
    uint8_t modes[HDGL_BATCH];
    hdgl_ladder_tick_t ticks[HDGL_BATCH];
    uint32_t refs[HDGL_BATCH];
    if (n > HDGL_BATCH) n = HDGL_BATCH;
    for (size_t j = 0; j < n; j++) {
        uint64_t mix = tick_mix(items[j].mode, items[j].a, items[j].b, items[j].tick, &items[j].ref);
        pts[j].a = items[j].a; pts[j].b = items[j].b;
        pts[j].s = (hdgl_clock_s(c, items[j].k) + mix) % HDGL_MERSENNE_61;   /* payload folded in */
        modes[j] = items[j].mode;
        memcpy(&ticks[j], items[j].tick, HDGL_TICK_BYTES);
        refs[j] = items[j].ref;
    }
    return hdgl_pack_batch_ex(dg, cap, pts, modes, ticks, refs, n);
}

/* Golden-phase mix of a byte run, as u32 words with coefficients
 * (i+1)*G mod 2^61-1: all nonzero, so any single changed word changes it. */
static uint64_t bytes_mix(const uint8_t *p, size_t len) {
    const uint64_t G = 0x9E3779B97F4A7C15ULL % HDGL_MERSENNE_61;
    __uint128_t acc = 0;
    uint64_t c = G;
    for (size_t o = 0; o < len; o += 4) {
        uint32_t w = 0;
        memcpy(&w, p + o, len - o < 4 ? len - o : 4);
        acc += (__uint128_t)w * c;
        if ((o & 0xfff) == 0xffc) acc %= HDGL_MERSENNE_61;           /* keep the sum in 128 bits */
        c += G; if (c >= HDGL_MERSENNE_61) c -= HDGL_MERSENNE_61;
    }
    return (uint64_t)(acc % HDGL_MERSENNE_61);
}

bool hdgl_wire_compact = false;

size_t hdgl_pack_compact(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap) {
    if (n == 0 || n > HDGL_BATCH || cap < 22 + n * HDGL_TICK_BYTES) return 0;
    int64_t k0 = items[0].k;
    uint8_t *p = dg + 16;
    int64_t span = c->span;
    *p++ = (uint8_t)(((k0 / span) % HDGL_ORBIT_N));                 /* slow hand */
    *p++ = (uint8_t)n;
    uint32_t bits = 0;
    for (size_t j = 0; j < n; j++) bits |= (uint32_t)items[j].mode << (2 * j);
    memcpy(p, &bits, 4); p += 4;
    for (size_t j = 0; j < n; j++) {
        const hdgl_item_t *it = &items[j];
        switch (it->mode) {
        case HDGL_MODE_LIBHIT: *p++ = (uint8_t)hdgl_clock_point_index(c, it->a, it->b); break;
        case HDGL_MODE_DUAL:   *p++ = (uint8_t)(it->ref >> 16); *p++ = (uint8_t)it->ref; break;
        case HDGL_MODE_SPARSE: memcpy(p, &it->ref, 3); p += 3; break;
        default:               memcpy(p, it->tick, HDGL_TICK_BYTES); p += HDGL_TICK_BYTES; break;
        }
    }
    size_t len = (size_t)(p - dg);
    int32_t a, b;
    hdgl_clock_point(c, k0, &a, &b);
    uint64_t s = (hdgl_clock_s(c, k0) + bytes_mix(dg + 16, len - 16)) % HDGL_MERSENNE_61;
    s |= 7ULL << 61;
    memcpy(dg, &a, 4); memcpy(dg + 4, &b, 4); memcpy(dg + 8, &s, 8);
    return len;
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
        } else if (it->mode == HDGL_MODE_SPARSE && (it->ref & HDGL_LATTICE_FLAG)) {
            d->emit(d->emit_ctx, d->lib->lat_tick[it->ref & ~HDGL_LATTICE_FLAG]);
        } else if (it->mode == HDGL_MODE_SPARSE) {
            long i = hdgl_library_find_number(d->lib, it->ref);
            int s = d->table.slot_of[i];
            if (s >= 0) table_touch(&d->table, s); else table_admit(&d->table, (int32_t)i);
            d->emit(d->emit_ctx, d->lib->tick[i]);
        } else if (it->mode == HDGL_MODE_DUAL) {
            int sx = (int)(it->ref >> 16), sy = (int)(it->ref & 0xffff);
            uint8_t c[HDGL_TICK_BYTES];
            hdgl_cascade(d->lib->tick[d->table.slot[sx]], d->lib->tick[d->table.slot[sy]], c);
            table_touch(&d->table, sx); table_touch(&d->table, sy);
            d->emit(d->emit_ctx, c);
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

static bool decode_compact(hdgl_decoder_t *d, const uint8_t *dg, size_t len) {
    if (len < 23) goto refuse;
    int32_t a, b;
    uint64_t s;
    memcpy(&a, dg, 4); memcpy(&b, dg + 4, 4); memcpy(&s, dg + 8, 8);
    s &= HDGL_MERSENNE_61;
    if (s >= HDGL_MERSENNE_61) goto refuse;
    hdgl_xi_t pt = { a, b, 0 };
    int64_t nphi = hdgl_norm_phi(&pt);
    if (nphi != 1 && nphi != -1) goto refuse;                                       /* ORACLE gate */
    s = (s + HDGL_MERSENNE_61 - bytes_mix(dg + 16, len - 16)) % HDGL_MERSENNE_61;
    unsigned h2 = dg[16], n = dg[17];
    uint32_t bits;
    memcpy(&bits, dg + 18, 4);
    if (h2 >= HDGL_ORBIT_N || n == 0 || n > HDGL_BATCH) goto refuse;
    if (n < HDGL_BATCH && (bits >> (2 * n)) != 0) goto refuse;
    size_t need = 22;
    for (unsigned j = 0; j < n; j++) {
        unsigned m = (bits >> (2 * j)) & 3;
        need += m == HDGL_MODE_LIBHIT ? 1 : m == HDGL_MODE_DUAL ? 2 : m == HDGL_MODE_SPARSE ? 3 : HDGL_TICK_BYTES;
    }
    if (need != len) goto refuse;
    int64_t k0;
    if (!hdgl_clock_place2(&d->clock, a, b, s, d->clock.points[h2][0], d->clock.points[h2][1], d->next_k, &k0))
        goto refuse;
    if (s != hdgl_clock_s(&d->clock, k0)) goto refuse;
    uint64_t back = hdgl_trace_prev(s), prev = hdgl_clock_s(&d->clock, k0 - 1);       /* Yin^-1 */
    if (back != prev && back != HDGL_MERSENNE_61 - prev) goto refuse;
    hdgl_item_t items[HDGL_BATCH];
    const uint8_t *p = dg + 22;
    for (unsigned j = 0; j < n; j++) {
        hdgl_item_t *it = &items[j];
        it->mode = (uint8_t)((bits >> (2 * j)) & 3);
        it->ref = 0;
        switch (it->mode) {
        case HDGL_MODE_LIBHIT:
            if (*p >= HDGL_ORBIT_N) goto refuse;
            it->a = d->clock.points[*p][0]; it->b = d->clock.points[*p][1]; p++;
            break;
        case HDGL_MODE_DUAL:
            if (p[0] >= HDGL_ORBIT_N || p[1] >= HDGL_ORBIT_N) goto refuse;
            it->ref = ((uint32_t)p[0] << 16) | p[1]; p += 2;
            break;
        case HDGL_MODE_SPARSE:
            memcpy(&it->ref, p, 3); p += 3;
            if (!sparse_ok(d->lib, it->ref)) goto refuse;
            break;
        default:
            memcpy(it->tick, p, HDGL_TICK_BYTES); p += HDGL_TICK_BYTES;
            break;
        }
    }
    for (unsigned j = 0; j < n; j++) {
        int64_t k = k0 + j;
        hdgl_item_t *it = &d->pending[k % HDGL_RING];
        if (k < d->next_k || k >= d->next_k + HDGL_RING || it->k == k) continue;
        uint8_t mode = items[j].mode;
        it->k = k; it->mode = mode; it->a = items[j].a; it->b = items[j].b; it->ref = items[j].ref;
        if (mode == HDGL_MODE_FULL7) memcpy(it->tick, items[j].tick, HDGL_TICK_BYTES);
        if (k > d->high_k) d->high_k = k;
    }
    apply(d);
    return true;
refuse:
    d->rejected++;
    return false;
}

bool hdgl_decode(hdgl_decoder_t *d, const uint8_t *dg, size_t len) {
    if (len >= 16 && (dg[15] >> 5) == 7) return decode_compact(d, dg, len);
    hdgl_xi_t pts[HDGL_BATCH];
    uint8_t modes[HDGL_BATCH];
    hdgl_ladder_tick_t ticks[HDGL_BATCH];
    uint32_t refs[HDGL_BATCH];
    long got = hdgl_unpack_batch(dg, len, pts, modes, ticks, refs, HDGL_BATCH);   /* ORACLE gate */
    int64_t k0;
    for (long j = 0; j < got; j++) {                                  /* take the payload mix out */
        uint64_t mix = tick_mix(modes[j], (int32_t)pts[j].a, (int32_t)pts[j].b, &ticks[j], &refs[j]);
        pts[j].s = (pts[j].s + HDGL_MERSENNE_61 - mix) % HDGL_MERSENNE_61;
    }
    bool placed = got >= 2 && modes[1] != HDGL_MODE_LIBHIT
        ? hdgl_clock_place2(&d->clock, (int32_t)pts[0].a, (int32_t)pts[0].b, pts[0].s,
                            (int32_t)pts[1].a, (int32_t)pts[1].b, d->next_k, &k0)
        : got >= 1 && hdgl_clock_place(&d->clock, (int32_t)pts[0].a, (int32_t)pts[0].b, pts[0].s, d->next_k, &k0);
    if (got <= 0 || modes[0] == HDGL_MODE_LIBHIT || !placed) {
        d->rejected++;
        return false;
    }
    for (long j = 0; j < got; j++) {
        int64_t k = k0 + j;
        int32_t ca, cb;
        if (pts[j].s != hdgl_clock_s(&d->clock, k)) goto refuse;                 /* off the chain */
        if (j == 0) {
            /* Yin^-1 once a datagram: its first trace rewinds to +-s(k0-1).
             * Every later tick is held to s(k) exactly, which already implies
             * the chain, so the modular square root is not repeated per tick. */
            uint64_t back = hdgl_trace_prev(pts[0].s), prev = hdgl_clock_s(&d->clock, k - 1);
            if (back != prev && back != HDGL_MERSENNE_61 - prev) goto refuse;
        }
        hdgl_clock_point(&d->clock, k, &ca, &cb);
        switch (modes[j]) {
        case HDGL_MODE_LIBHIT:
            if (hdgl_clock_point_index(&d->clock, (int32_t)pts[j].a, (int32_t)pts[j].b) < 0) goto refuse;
            break;
        case HDGL_MODE_DUAL:
            if ((refs[j] >> 16) >= HDGL_ORBIT_N || (refs[j] & 0xffff) >= HDGL_ORBIT_N) goto refuse;
            if (pts[j].a != ca || pts[j].b != cb) goto refuse;
            break;
        case HDGL_MODE_SPARSE:
            if (!sparse_ok(d->lib, refs[j])) goto refuse;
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

#define MMSG 32                      /* datagrams per sendmmsg / recvmmsg */

typedef struct {
    int fd;
    const struct sockaddr_in *dest;
    hdgl_encoder_t enc;
    hdgl_item_t *ring;
    int64_t encoded, acked;
    hdgl_tx_stats_t *st;
    uint8_t out[MMSG][HDGL_DATAGRAM_MAX];
    size_t  out_len[MMSG], nout;
    double  pace, last_cut, last_grow;   /* auto pace: ticks a second */
    int64_t max_lost;
    bool    auto_pace, genome_bad;
    int     state, quiet, nrate;         /* Kuramoto lifecycle */
    double  rate[8], cv;
    double  srtt, min_rtt, last_ping;    /* round trip from pilot pings, seconds */
    double  next_send;                   /* pacing clock, for first sends and resends alike */
    int64_t acked_at_grow;               /* acked count at the last growth step */
    double *first_at, *last_at;          /* per datagram slot: first and latest send */
} tx_t;

#define NDG (HDGL_RING / HDGL_BATCH)

/* Auto pace: the substrate's 8D Kuramoto lifecycle,
 * PLUCK -> SUSTAIN -> FINETUNE -> LOCK, with its emergent coefficients
 *     K_j = n_fund * phi^(1-j), gamma_j = cf2 * phi^-j, cf2 = phi^-4 / 3,
 * so K/gamma = 12 phi^4 in every state. Per round trip the pace grows by
 * K_j * gamma_j: 31.5%, 12.0%, 4.6%, 1.75%.
 * Pilots (ladder_codec's pilot rows): every 50 ms the sender sends 'P' and
 * its clock; the receiver echoes 'Q'; the shortest echo is the reference.
 * Trouble (a newly lost epoch, or an echo past twice the reference + 10 ms)
 * cuts the pace by phi^(-1/3) and moves one state on. The disorder is the CV
 * of the delivered rate over the last 8 round trips: below the state's exit
 * (0.50, 0.30, 0.10) it also moves on, and below 0.05 it is LOCK. Lock is a
 * readout (wu-wei): after 8 quiet round trips the lattice is plucked again
 * one state back, so a link that frees up is found. */
static const char *const PACE_STATE[4] = { "PLUCK", "SUSTAIN", "FINETUNE", "LOCK" };
static double pace_kg(int j) {
    double phi = hdgl_phi_emergent(), cf2 = pow(phi, -4) / 3.0;
    return 4.0 * pow(phi, 1 - j) * cf2 * pow(phi, -j);
}
static void pace_cut(tx_t *t) {
    double n = now();
    if (n - t->last_cut < t->srtt) return;
    t->pace *= pow(hdgl_phi_emergent(), -1.0 / 3.0);
    if (t->pace < 2000) t->pace = 2000;
    if (t->state < 3) t->state++;
    t->quiet = 0;
    t->last_cut = t->last_grow = n;
}
static void pace_loss(tx_t *t, int64_t k) {
    if (!t->auto_pace || k <= t->max_lost) return;
    t->max_lost = k;
    /* only a datagram first sent after the last cut speaks for the new pace */
    if (t->first_at[(size_t)(k / HDGL_BATCH) % NDG] > t->last_cut) pace_cut(t);
}
static void pace_echo(tx_t *t, double sent) {
    double rtt = now() - sent;
    if (rtt <= 0 || rtt > 10) return;
    if (t->min_rtt == 0 || rtt < t->min_rtt) t->min_rtt = rtt;
    t->srtt = 0.875 * t->srtt + 0.125 * rtt;
    if (t->auto_pace && rtt > 2.0 * t->min_rtt + 0.01) pace_cut(t);
}
static void pace_grow(tx_t *t, double n) {
    if (!t->auto_pace || n - t->last_grow < t->srtt) return;
    double delivered = (double)(t->acked - t->acked_at_grow) / (n - t->last_grow);
    t->rate[t->nrate++ % 8] = delivered;
    if (t->nrate >= 8) {                                          /* disorder */
        double m = 0, v = 0;
        for (int i = 0; i < 8; i++) m += t->rate[i];
        m /= 8;
        for (int i = 0; i < 8; i++) v += (t->rate[i] - m) * (t->rate[i] - m);
        t->cv = m > 0 ? sqrt(v / 8) / m : 1;
        static const double exit_cv[4] = { 0.50, 0.30, 0.10, 0.05 };
        if (t->state < 3 && t->cv < exit_cv[t->state]) t->state++;
    }
    if (++t->quiet >= 8 && t->state > 0) { t->state--; t->quiet = 0; }   /* pluck again */
    /* grow only while the far end keeps up (within a third of the pace) */
    if (t->pace < 1.33 * delivered + 5000) t->pace *= 1.0 + pace_kg(t->state);
    t->acked_at_grow = t->acked;
    t->last_grow = n;
}

static void tx_flush(tx_t *t) {
    struct mmsghdr m[MMSG];
    struct iovec v[MMSG];
    size_t done = 0;
    for (size_t i = 0; i < t->nout; i++) {
        v[i].iov_base = t->out[i]; v[i].iov_len = t->out_len[i];
        memset(&m[i], 0, sizeof m[i]);
        m[i].msg_hdr.msg_iov = &v[i]; m[i].msg_hdr.msg_iovlen = 1;
        m[i].msg_hdr.msg_name = (void *)t->dest; m[i].msg_hdr.msg_namelen = sizeof *t->dest;
    }
    while (done < t->nout) {
        int r = sendmmsg(t->fd, m + done, (unsigned)(t->nout - done), 0);
        t->st->syscalls++;
        if (r > 0) { done += (size_t)r; continue; }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS && errno != EINTR) break;
        struct pollfd p = { t->fd, POLLOUT, 0 };
        poll(&p, 1, 1);
    }
    t->nout = 0;
}

static void tx_queue(tx_t *t, const uint8_t *dg, size_t len) {
    memcpy(t->out[t->nout], dg, len);
    t->out_len[t->nout++] = len;
    t->st->datagrams++; t->st->wire_bytes += len + 28;
    if (t->nout == MMSG) tx_flush(t);
}

static void tx_send_from(tx_t *t, int64_t start) {
    if (start < 0 || start >= t->encoded || start < t->encoded - HDGL_RING + HDGL_BATCH) return;
    size_t slot = (size_t)(start / HDGL_BATCH) % NDG;
    double tn = now();
    if (tn - t->last_at[slot] < 1.2 * t->srtt + 0.005) return;  /* its last copy may still be on the way */
    t->last_at[slot] = tn;
    hdgl_item_t batch[HDGL_BATCH];
    size_t n = 0;
    for (int64_t k = start; k < t->encoded && n < HDGL_BATCH; k++) batch[n++] = t->ring[k % HDGL_RING];
    uint8_t dg[HDGL_DATAGRAM_MAX];
    size_t len = (hdgl_wire_compact ? hdgl_pack_compact : hdgl_pack_items)(&t->enc.clock, batch, n, dg, sizeof dg);
    tx_queue(t, dg, len);
    t->st->resent += n;
    if (t->pace > 0) t->next_send += (double)n / t->pace;         /* resends use the same pace */
}

static bool tx_serve(tx_t *t) {
    bool done = false;
    uint8_t msg[1 + 8 * 256];
    for (;;) {
        ssize_t r = recv(t->fd, msg, sizeof msg, 0);
        if (r <= 0) { tx_flush(t); return done; }
        if (msg[0] == 'D') {
            done = true;
        } else if (msg[0] == 'G' && r == 9) {                         /* genome64 of the far end */
            if (get_u64(msg + 1) != t->enc.lib->genome64) { t->genome_bad = true; done = true; }
        } else if (msg[0] == 'A' && r >= 9) {
            int64_t a = (int64_t)get_u64(msg + 1);
            if (a > t->acked) t->acked = a;
        } else if (msg[0] == 'Q' && r == 9) {
            double sent;
            memcpy(&sent, msg + 1, 8);
            pace_echo(t, sent);
        } else if (msg[0] == 'N') {
            int64_t last = -1;
            for (ssize_t o = 1; o + 8 <= r; o += 8) {                 /* resend whole datagrams */
                int64_t k = (int64_t)get_u64(msg + o), start = k - k % HDGL_BATCH;
                pace_loss(t, k);
                if (start != last) tx_send_from(t, start);
                last = start;
            }
        } else if (msg[0] == 'T' && r >= 9) {
            int64_t k = (int64_t)get_u64(msg + 1);
            for (int64_t s = k - k % HDGL_BATCH; s < t->encoded; s += HDGL_BATCH) tx_send_from(t, s);
        }
    }
}

double hdgl_tx_pace = 0;

static void pace_until(double t) {
    for (double n = now(); n < t; n = now()) {
        double d = t - n;
        struct timespec ts = { 0, (long)(d > 0.001 ? 500000 : 0) };
        if (ts.tv_nsec) nanosleep(&ts, NULL);
    }
}

int hdgl_tx_run(int fd, const struct sockaddr_in *dest, const hdgl_library_t *lib,
                hdgl_source_fn src, void *src_ctx, unsigned withhold_every, hdgl_tx_stats_t *st) {
    tx_t *tp = calloc(1, sizeof *tp);
    if (!tp) return -1;
    memset(st, 0, sizeof *st);
    tp->fd = fd; tp->dest = dest; tp->st = st;
    tp->auto_pace = hdgl_tx_pace < 0;
    tp->pace = tp->auto_pace ? 20000.0 : hdgl_tx_pace;
    tp->max_lost = -1;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    tp->ring = malloc(HDGL_RING * sizeof *tp->ring);
    tp->first_at = calloc(NDG, sizeof(double));
    tp->last_at = calloc(NDG, sizeof(double));
    tp->srtt = 0.1;
    if (!tp->ring || !tp->first_at || !tp->last_at || hdgl_encoder_init(&tp->enc, lib) != 0) {
        free(tp->ring); free(tp->first_at); free(tp->last_at); free(tp); return -1;
    }
    /* in flight: what the rings hold (both clock hands place 1,987,440) */
    const int64_t window = HDGL_RING - 4 * HDGL_BATCH;
    const int64_t near_window = tp->enc.clock.span / 2 - 4 * HDGL_BATCH;   /* one hand only */
    uint8_t tick[HDGL_TICK_BYTES], dg[HDGL_DATAGRAM_MAX];
    hdgl_item_t batch[HDGL_BATCH];
    size_t nb = 0;
    uint64_t first_sends = 0;
    double t0 = now(), last_trace = 0;
    tp->next_send = t0;
    const bool trace = getenv("HDGL_TRACE") != NULL;              /* progress lines on stderr */
    bool more = true;
    while (more) {
        more = src(src_ctx, tick);
        if (more) {
            while (tp->encoded - tp->acked >= window) {
                tx_flush(tp);
                tx_serve(tp);
                struct pollfd p = { fd, POLLIN, 0 };
                poll(&p, 1, 1);
            }
            hdgl_encode(&tp->enc, tick, &batch[nb]);
            tp->ring[batch[nb].k % HDGL_RING] = batch[nb];
            tp->encoded++; nb++;
        }
        if (nb == HDGL_BATCH || (!more && nb)) {
            while (nb == 1 && tp->encoded - tp->acked >= near_window) {   /* a lone tick has one hand */
                tx_flush(tp);
                tx_serve(tp);
                struct pollfd p = { fd, POLLIN, 0 };
                poll(&p, 1, 1);
            }
            size_t len = (hdgl_wire_compact ? hdgl_pack_compact : hdgl_pack_items)(&tp->enc.clock, batch, nb, dg, sizeof dg);
            if (trace && now() - last_trace > 0.5) {
                last_trace = now();
                fprintf(stderr, "  t=%.1fs encoded %lld acked %lld pace %.0f %s cv %.3f rtt %.0f/%.0f ms resent %llu\n",
                        last_trace - t0, (long long)tp->encoded, (long long)tp->acked, tp->pace, PACE_STATE[tp->state], tp->cv,
                        tp->srtt * 1e3, tp->min_rtt * 1e3, (unsigned long long)st->resent);
            }
            if (now() - tp->last_ping > 0.05) {                       /* pilot */
                uint8_t ping[9] = { 'P' };
                double tn = now();
                memcpy(ping + 1, &tn, 8);
                tx_flush(tp);
                send_all(fd, ping, sizeof ping, dest);
                tp->last_ping = tn;
            }
            if (tp->pace > 0) {                                       /* keep to the link's pace */
                pace_grow(tp, now());
                tp->next_send += (double)nb / tp->pace;
                if (tp->next_send > now() + 0.0005) { tx_flush(tp); tx_serve(tp); pace_until(tp->next_send); }
                else if (tp->next_send < now() - 0.05) tp->next_send = now() - 0.05;
            }
            first_sends++;
            size_t slot = (size_t)(batch[0].k / HDGL_BATCH) % NDG;
            tp->first_at[slot] = tp->last_at[slot] = now();
            if (withhold_every && first_sends % withhold_every == 0) {
                st->withheld += nb;                                   /* never sent the first time */
            } else {
                tx_queue(tp, dg, len);
            }
            nb = 0;
            if (first_sends % 64 == 0) tx_serve(tp);
            if (tp->genome_bad) break;
        }
    }
    tx_flush(tp);
    uint8_t fin[9] = { 'F' };
    put_u64(fin + 1, (uint64_t)tp->encoded);
    double last_fin = 0;
    for (; !tp->genome_bad;) {
        if (now() - last_fin > 0.02) { send_all(fd, fin, sizeof fin, dest); last_fin = now(); }
        if (tx_serve(tp)) break;
        struct pollfd p = { fd, POLLIN, 0 };
        poll(&p, 1, 5);
    }
    st->seconds = now() - t0;
    st->ticks = (uint64_t)tp->encoded;
    st->pace = tp->pace;
    st->rtt = tp->srtt;
    st->state = PACE_STATE[tp->state];
    int rc = tp->genome_bad ? -2 : 0;
    if (rc) fprintf(stderr, "the receiver holds a different library or lattice (genome64 differs): stopped\n");
    memcpy(st->counts, tp->enc.counts, sizeof st->counts);
    hdgl_encoder_free(&tp->enc);
    free(tp->ring); free(tp->first_at); free(tp->last_at);
    free(tp);
    return rc;
}

int hdgl_rx_run(int fd, const hdgl_library_t *lib, hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st) {
    return hdgl_rx_run_hello(fd, NULL, lib, emit, emit_ctx, st);
}

int hdgl_rx_run_hello(int fd, const struct sockaddr_in *hello, const hdgl_library_t *lib,
                      hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st) {
    int genome_sent = 0;
    hdgl_decoder_t d;
    memset(st, 0, sizeof *st);
    if (hdgl_decoder_init(&d, lib, emit, emit_ctx) != 0) return -1;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    struct sockaddr_in peer;
    bool have_peer = false;
    int64_t count = -1;
    double t_first = 0, last_rx = now(), last_ack = 0, last_nack = 0;
    int64_t acked_at = 0;
    static uint8_t bufs[MMSG][HDGL_DATAGRAM_MAX + 64];
    uint8_t msg[1 + 8 * 160];
    struct mmsghdr m[MMSG];
    struct iovec v[MMSG];
    struct sockaddr_in from[MMSG];
    static int64_t lost[8192];
    while (count < 0 || d.next_k < count) {
        struct pollfd p = { fd, POLLIN, 0 };
        poll(&p, 1, 5);
        for (;;) {
            for (int i = 0; i < MMSG; i++) {
                v[i].iov_base = bufs[i]; v[i].iov_len = sizeof bufs[i];
                memset(&m[i], 0, sizeof m[i]);
                m[i].msg_hdr.msg_iov = &v[i]; m[i].msg_hdr.msg_iovlen = 1;
                m[i].msg_hdr.msg_name = &from[i]; m[i].msg_hdr.msg_namelen = sizeof from[i];
            }
            int got = recvmmsg(fd, m, MMSG, MSG_DONTWAIT, NULL);
            st->syscalls++;
            if (got <= 0) break;
            for (int i = 0; i < got; i++) {
                size_t r = m[i].msg_len;
                if (r <= 9 && bufs[i][0] == 'H') continue;            /* someone's hello, not data */
                if (r == 9 && bufs[i][0] == 'P') {                    /* pilot: echo it at once */
                    bufs[i][0] = 'Q';
                    send_all(fd, bufs[i], 9, &from[i]);
                    continue;
                }
                if (!have_peer) { peer = from[i]; have_peer = true; t_first = now(); }
                if (r <= 9) {
                    if (r == 9 && bufs[i][0] == 'F') count = (int64_t)get_u64(bufs[i] + 1);
                    continue;
                }
                last_rx = now();                                      /* data only: 'F' repeats */
                hdgl_decode(&d, bufs[i], r);
            }
            if (got < MMSG) break;
        }
        double t = now();
        if (!have_peer) {
            if (hello && t - last_ack > 0.05) {
                uint8_t h[9] = { 'H' };
                put_u64(h + 1, lib->genome64);
                send_all(fd, h, 9, hello);
                last_ack = t;
            }
            continue;
        }
        if (t - last_ack > 0.005 || d.next_k - acked_at >= HDGL_RING / 8) {
            acked_at = d.next_k;
            msg[0] = 'A'; put_u64(msg + 1, (uint64_t)d.next_k);
            send_all(fd, msg, 9, &peer);
            if (genome_sent < 64) {                                   /* our genome64, early on */
                uint8_t g[9] = { 'G' };
                put_u64(g + 1, lib->genome64);
                send_all(fd, g, 9, &peer);
                genome_sent++;
            }
            last_ack = t;
        }
        if (d.high_k >= d.next_k && t - last_nack > 0.004) {
            /* ask by whole datagrams: one epoch per lost datagram, up to 160 */
            size_t n = hdgl_decoder_missing(&d, lost, 8192), m = 0;
            int64_t last = -1;
            for (size_t i = 0; i < n && m < 160; i++) {
                int64_t start = lost[i] - lost[i] % HDGL_BATCH;
                if (start == last) continue;
                put_u64(msg + 1 + 8 * m++, (uint64_t)start);
                last = start;
            }
            if (m) {
                msg[0] = 'N';
                send_all(fd, msg, 1 + 8 * m, &peer);
                st->asked += m;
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
