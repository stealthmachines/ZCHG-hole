/* hdgl_step.c - see include/hdgl_step.h */
#include "hdgl_step.h"
#include <math.h>
#include <string.h>

#define MODE_STEP 0
#define MODE_PLAIN 1
#define FIB_N 40

static uint32_t g_fib[FIB_N];          /* STEP positions 1, 2, 3, 5, 8, ... */

static void fib_init(void) {
    if (g_fib[0]) return;
    uint32_t a = 1, b = 1;             /* STEP(a,b) = (a+b, a) from the axiom (1,1) */
    for (int i = 0; i < FIB_N; i++) { uint32_t na = a + b; b = a; a = na; g_fib[i] = b; }
}

void hdgl_library_init(hdgl_library_t *L) {
    fib_init();
    for (int c = 0; c < 256; c++)
        for (int k = 0; k < 256; k++) { L->sym[c][k] = (uint8_t)k; L->pos[c][k] = (uint8_t)k; L->cnt[c][k] = 0; }
    L->prev = 0;
}

/* ---- bits ---------------------------------------------------------------- */
typedef struct { uint8_t *p; size_t cap, nbits; int over; } bw_t;
static void put_bit(bw_t *w, int bit) {
    if (!w) return;
    size_t byte = w->nbits >> 3;
    if (byte >= w->cap) { w->over = 1; return; }
    if ((w->nbits & 7) == 0) w->p[byte] = 0;
    if (bit) w->p[byte] |= (uint8_t)(1u << (w->nbits & 7));
    w->nbits++;
}
typedef struct { const uint8_t *p; size_t nbits, at; } br_t;
static int get_bit(br_t *r) {
    if (r->at >= r->nbits) return -1;
    int b = (r->p[r->at >> 3] >> (r->at & 7)) & 1;
    r->at++;
    return b;
}

/* The Zeckendorf word of n >= 1, low STEP first, closed by a 1: ends in "11". */
static void put_word(bw_t *w, uint32_t n) {
    if (!w) return;
    int top = 0;
    while (top + 1 < FIB_N && g_fib[top + 1] <= n) top++;
    uint8_t digit[FIB_N] = {0};
    for (int i = top; i >= 0; i--) if (g_fib[i] <= n) { digit[i] = 1; n -= g_fib[i]; }
    for (int i = 0; i <= top; i++) put_bit(w, digit[i]);
    put_bit(w, 1);
}
static long get_word(br_t *r) {
    long sum = 0; int last = 0;
    for (int i = 0; i < FIB_N + 1; i++) {
        int b = get_bit(r);
        if (b < 0) return -1;
        if (b && last) return sum;
        if (b) { if (i >= FIB_N) return -1; sum += g_fib[i]; }
        last = b;
    }
    return -1;
}

/* ---- the living library -------------------------------------------------- */
static void learn(hdgl_library_t *L, uint8_t ctx, uint8_t b) {
    uint16_t *cnt = L->cnt[ctx];
    if (++cnt[b] == 0xFFFF) for (int k = 0; k < 256; k++) cnt[k] >>= 1;
    uint8_t *sym = L->sym[ctx], *pos = L->pos[ctx];
    int r = pos[b];
    while (r > 0 && cnt[sym[r - 1]] <= cnt[b]) {          /* climb past what it now outnumbers */
        uint8_t o = sym[r - 1];
        sym[r - 1] = b; sym[r] = o; pos[o] = (uint8_t)r; pos[b] = (uint8_t)(r - 1);
        r--;
    }
}

/* Words for one block; w == NULL only teaches the library (a plain block). */
static void code_block(hdgl_library_t *L, const uint8_t *d, size_t n, bw_t *w) {
    size_t i = 0;
    while (i < n) {
        uint8_t b = d[i];
        if (b == L->prev) {                                  /* stay on the point: one word for the run */
            size_t run = 1;
            while (i + run < n && d[i + run] == b) run++;
            put_word(w, 1);
            put_word(w, (uint32_t)run);
            i += run;
            continue;
        }
        uint8_t ctx = L->prev;
        put_word(w, (uint32_t)L->pos[ctx][b] + 2);
        learn(L, ctx, b);
        L->prev = b;
        i++;
    }
}

static size_t put_len(uint8_t *p, size_t v) {
    if (v < 128) { p[0] = (uint8_t)v; return 1; }
    p[0] = (uint8_t)(0x80 | (v >> 8)); p[1] = (uint8_t)v; return 2;
}

size_t hdgl_step_encode(hdgl_library_t *L, const uint8_t *data, size_t n, uint8_t *out, size_t out_cap) {
    size_t o = 0;
    for (size_t off = 0; off < n; ) {
        size_t take = n - off < HDGL_STEP_BLOCK ? n - off : HDGL_STEP_BLOCK;
        uint8_t rec[HDGL_STEP_RECORD_MAX];
        bw_t w = { rec + 3, take, 0, 0 };                    /* a word stream no shorter than the bytes loses */
        code_block(L, data + off, take, &w);
        size_t body;
        if (!w.over && (w.nbits + 7) / 8 < take) { rec[0] = MODE_STEP; body = (w.nbits + 7) / 8; }
        else { rec[0] = MODE_PLAIN; memcpy(rec + 3, data + off, take); body = take; }
        rec[1] = (uint8_t)take; rec[2] = (uint8_t)(take >> 8);
        size_t rl = 3 + body;
        size_t ticks = (rl + HDGL_LADDER_TICK - 1) / HDGL_LADDER_TICK;     /* whole ladder ticks */
        memset(rec + rl, 0, ticks * HDGL_LADDER_TICK - rl);
        rl = ticks * HDGL_LADDER_TICK;
        if (o + 2 + rl > out_cap) return 0;
        o += put_len(out + o, rl);
        memcpy(out + o, rec, rl);
        o += rl;
        off += take;
    }
    return o;
}

static long take_record(hdgl_library_t *L, const uint8_t *rec, size_t len, uint8_t *out, size_t out_cap) {
    if (len < 3) return -1;
    size_t n = rec[1] | ((size_t)rec[2] << 8);
    if (n == 0 || n > HDGL_STEP_BLOCK || n > out_cap) return -1;
    if (rec[0] == MODE_PLAIN) {
        if (len < 3 + n) return -1;
        memcpy(out, rec + 3, n);
        code_block(L, out, n, NULL);                          /* learn it as the sender did */
        return (long)n;
    }
    if (rec[0] != MODE_STEP) return -1;
    br_t r = { rec + 3, (len - 3) * 8, 0 };
    size_t o = 0;
    while (o < n) {
        long t = get_word(&r);
        if (t < 1) return -1;
        if (t == 1) {
            long run = get_word(&r);
            if (run < 1 || (size_t)run > n - o) return -1;
            memset(out + o, L->prev, (size_t)run);
            o += (size_t)run;
            continue;
        }
        if (t - 2 > 255) return -1;
        uint8_t ctx = L->prev, b = L->sym[ctx][t - 2];
        out[o++] = b;
        learn(L, ctx, b);
        L->prev = b;
    }
    return (long)n;
}

static long record_size(const uint8_t *p, size_t avail, size_t *hdr, size_t *body) {
    if (avail < 1) return 0;
    if (p[0] < 128) { *hdr = 1; *body = p[0]; }
    else { if (avail < 2) return 0; *hdr = 2; *body = ((size_t)(p[0] & 0x7F) << 8) | p[1]; }
    if (*body < 3 || *body > HDGL_STEP_RECORD_MAX) return -1;
    return avail >= *hdr + *body ? (long)(*hdr + *body) : 0;
}

long hdgl_step_decode(hdgl_library_t *L, hdgl_step_dec_t *d, const uint8_t *in, size_t n,
                      uint8_t *out, size_t out_cap) {
    size_t o = 0, hdr, body;
    for (size_t i = 0; i < n; ) {
        /* gather into the carry buffer until one record is whole */
        if (d->len > 0 || record_size(in + i, n - i, &hdr, &body) == 0) {
            size_t want;
            if (d->len == 0 || (d->len == 1 && d->buf[0] >= 128)) want = 1;
            else {
                size_t h = d->buf[0] < 128 ? 1 : 2;
                size_t b = d->buf[0] < 128 ? d->buf[0] : (((size_t)(d->buf[0] & 0x7F) << 8) | d->buf[1]);
                if (b < 3 || b > HDGL_STEP_RECORD_MAX) return -1;
                want = h + b - d->len;
            }
            size_t c = want < n - i ? want : n - i;
            memcpy(d->buf + d->len, in + i, c); d->len += c; i += c;
            long rs = record_size(d->buf, d->len, &hdr, &body);
            if (rs < 0) return -1;
            if (rs > 0) {
                long k = take_record(L, d->buf + hdr, body, out + o, out_cap - o);
                if (k < 0) return -1;
                o += (size_t)k; d->len = 0;
            }
            continue;
        }
        long rs = record_size(in + i, n - i, &hdr, &body);
        if (rs < 0) return -1;
        long k = take_record(L, in + i + hdr, body, out + o, out_cap - o);
        if (k < 0) return -1;
        o += (size_t)k; i += (size_t)rs;
    }
    return (long)o;
}

/* ---- ladder ticks as analog values ---------------------------------------- */
static const double PHI = 1.6180339887498949;
#define DEPTH  0.4
#define DRANGE 0.25
#define LADDER_R 0.743

static void ladder_refs(double aref[HDGL_LADDER_RUNGS], double dnom[HDGL_LADDER_RUNGS]) {
    double base = sqrt(PHI) * pow(LADDER_R, PHI), gt = 2.0 - PHI;   /* golden turn 1/phi^2 */
    for (int k = 0; k < HDGL_LADDER_RUNGS; k++) {
        aref[k] = pow(base, k);
        dnom[k] = k == 0 ? 0.25 : fmod(k * gt, 1.0);
    }
}

void hdgl_ladder_values(const uint8_t tick[HDGL_LADDER_TICK], double amp[HDGL_LADDER_RUNGS], double delay[HDGL_LADDER_RUNGS]) {
    double aref[HDGL_LADDER_RUNGS], dnom[HDGL_LADDER_RUNGS];
    ladder_refs(aref, dnom);
    for (int k = 0; k < HDGL_LADDER_RUNGS; k++) {
        double xa = ((tick[k] & 15) + 0.5) / 16.0, xd = ((tick[k] >> 4) + 0.5) / 16.0;
        amp[k] = aref[k] * (1 + 2 * DEPTH * (xa - 0.5));
        delay[k] = dnom[k] + 2 * DRANGE * (xd - 0.5);
    }
}

void hdgl_ladder_peel(const double amp[HDGL_LADDER_RUNGS], const double delay[HDGL_LADDER_RUNGS], uint8_t tick[HDGL_LADDER_TICK]) {
    double aref[HDGL_LADDER_RUNGS], dnom[HDGL_LADDER_RUNGS];
    ladder_refs(aref, dnom);
    for (int k = 0; k < HDGL_LADDER_RUNGS; k++) {
        double xa = 0.5 + (amp[k] / aref[k] - 1) / (2 * DEPTH);
        double dd = fmod(delay[k] - dnom[k] + 1.5, 1.0) - 0.5;        /* delay relative to the rung's golden offset */
        double xd = 0.5 + dd / (2 * DRANGE);
        int la = (int)floor(xa * 16), ld = (int)floor(xd * 16);
        la = la < 0 ? 0 : la > 15 ? 15 : la;
        ld = ld < 0 ? 0 : ld > 15 ? 15 : ld;
        tick[k] = (uint8_t)(la | (ld << 4));
    }
}
