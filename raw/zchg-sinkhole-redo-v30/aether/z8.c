/* z8.c - see z8.h */
#include "z8.h"
#include "aether.h"
#include <math.h>
#include <string.h>

#define PI2 (8.0 * atan(1.0))
#define LV 128
#define RMAX 120.0
#define PROBE 2048

void z8_init(z8_t *t, const void *seed, size_t slen) {
    uint8_t k[16]; ae4_mix(seed, slen, "z8", 2, "", 0, k, 16);
    uint64_t sa = 0, sb = 0; for (int i = 0; i < 8; i++) { sa |= (uint64_t)k[i] << (8 * i); sb |= (uint64_t)k[8 + i] << (8 * i); }
    ae4_start(&t->R, sa | (1ULL << 63));                    /* SEED_A: where on the orbit */
    for (uint64_t i = 0; i < (sb & 0xFFFF); i++) ae4_fire(&t->R);   /* SEED_B: the ring offset */
    t->healed = t->lost_steps = t->bad_steps = t->refused = 0;
}

typedef struct { double ref; double twist; int octave; uint16_t lock; } stepinfo_t;
static void read_th(const uint64_t *th, const ae4_xi_t *r, stepinfo_t *s, int want_lock) {
    s->ref = PI2 * ae4_digit(th, 0) / 4096.0;
    s->octave = (int)(ae4_digit(th, 1) & 7);
    s->twist = s->octave * ae_golden_angle();
    if (want_lock) { int par = ae4_cassini(r); s->lock = (uint16_t)((par & 1) << 15 | (((ae4_digit(th, 2) << 3) | (ae4_digit(th, 3) >> 9)) & 0x7FFF)); }
}
static void read_ring(const ae4_xi_t *r, stepinfo_t *s, int want_lock) { uint64_t th[AE4_L]; ae4_theta(r, th); read_th(th, r, s, want_lock); }
/* The read-out theta = a*PHI + b is linear in the ring pair, and one step is (a,b) -> (a+b, a), so theta(n+1) = theta(n) + theta(n-1) EXACTLY (mod 2^4096):
 * the two 4096-bit multiplies per step become one 4096-bit addition. The output is bit-for-bit what the multiplies gave; two multiplies start a frame. */
typedef struct { uint64_t cur[AE4_L], prev[AE4_L]; } thw_t;
static void thw_init(thw_t *w, const ae4_xi_t *r) { ae4_xi_t p = *r; ae4_water(&p); ae4_theta(r, w->cur); ae4_theta(&p, w->prev); }
static void thw_step(thw_t *w) { uint64_t n[AE4_L]; ae4_theta_add(n, w->cur, w->prev); memcpy(w->prev, w->cur, sizeof n); memcpy(w->cur, n, sizeof n); }
static int8_t clip8(double v) { v = floor(v + 0.5); return (int8_t)(v > 127 ? 127 : v < -127 ? -127 : v); }

/* ----------------------------------------------------------- manifold M */

int z8_manifold_ok(int K) {
    int n = K + 1;                                           /* vertices of the simplex: DIM = K + 1 */
    if (n < 1 || n > 12) return 0;
    uint64_t C[13][13]; memset(C, 0, sizeof C);
    for (int i = 0; i <= 12; i++) { C[i][0] = 1; for (int j = 1; j <= i; j++) C[i][j] = C[i - 1][j - 1] + (j <= i - 1 ? C[i - 1][j] : 0); }
    /* faces of the barycentric subdivision = chains of nonempty subsets; ways[L][s] = chains of L subsets ending at size s */
    int64_t ways[14][13]; memset(ways, 0, sizeof ways);
    for (int s = 1; s <= n; s++) ways[1][s] = (int64_t)C[n][s];
    for (int L = 2; L <= n; L++) for (int s = L; s <= n; s++) for (int u = L - 1; u < s; u++) ways[L][s] += ways[L - 1][u] * (int64_t)C[n - u][s - u];
    int64_t euler = 0, verts = 0, top = 0;
    for (int L = 1; L <= n; L++) { int64_t f = 0; for (int s = 1; s <= n; s++) f += ways[L][s]; euler += (L & 1 ? 1 : -1) * f; if (L == 1) verts = f; top = L - 1; }
    return verts >= n && top == n - 1 && euler == 1 && (n == 1 || verts > n);   /* more vertices (after the first), same dimension, Euler of a simplex */
}

/* ------------------------------------------------------------------ TX */

size_t z8_tx(z8_t *t, const uint16_t *sym, int m, uint8_t *frame) {
    stepinfo_t s; thw_t w; thw_init(&w, &t->R); read_th(w.cur, &t->R, &s, 1);
    frame[0] = (uint8_t)s.lock; frame[1] = (uint8_t)(s.lock >> 8);
    double phi = ae_phi();
    for (int i = 0; i < m; i++) {
        if (i) read_th(w.cur, &t->R, &s, 0);
        unsigned a = sym[i] & 127, r = (sym[i] >> 7) & 3;
        double th = s.ref + PI2 * a / LV, rad = RMAX * pow(phi, -(double)r);        /* TX_B: the radius, and the angle, off the ring */
        uint8_t *o = frame + Z8_LOCK + i * Z8_STEP;
        o[0] = (uint8_t)clip8(rad * cos(th + s.twist)); o[1] = (uint8_t)clip8(rad * sin(th + s.twist));       /* S+ */
        o[2] = (uint8_t)clip8(rad * cos(th - s.twist)); o[3] = (uint8_t)clip8(rad * sin(th - s.twist));       /* S- */
        ae4_fire(&t->R); thw_step(&w);                                               /* (A, B) -> (B, A + B) */
    }
    return Z8_LOCK + (size_t)m * Z8_STEP;
}

/* ------------------------------------------------------------------ RX */

static int lock_of(const ae4_xi_t *r) { stepinfo_t s; read_ring(r, &s, 1); return s.lock; }

int z8_rx(z8_t *t, const uint8_t *frame, size_t flen, uint16_t *sym, uint8_t *bad, int64_t *gap) {
    if (flen < Z8_LOCK + Z8_STEP || (flen - Z8_LOCK) % Z8_STEP) return -1;
    int m = (int)((flen - Z8_LOCK) / Z8_STEP);
    if (m > Z8D_MAXSTEPS) return -1;                                         /* longer than any frame we send: refused, never written past the buffer */
    uint16_t want = (uint16_t)(frame[0] | frame[1] << 8);
    ae4_xi_t c = t->R; int64_t moved = 0; int locked = lock_of(&c) == want;
    if (!locked) {                                                         /* HEAL: probe the ring's neighbours */
        ae4_xi_t f = t->R, b = t->R;
        for (int d = 1; d <= PROBE && !locked; d++) {
            ae4_fire(&f); if (lock_of(&f) == want) { c = f; moved = d; locked = 1; break; }
            ae4_water(&b); if (lock_of(&b) == want) { c = b; moved = -d; locked = 1; break; }
        }
        if (!locked) { t->refused++; return -1; }
        t->healed++;
    }
    if (moved > 0) t->lost_steps += (uint64_t)moved;
    double phi = ae_phi(); thw_t w; thw_init(&w, &c);
    for (int i = 0; i < m; i++) {
        stepinfo_t s; read_th(w.cur, &c, &s, 0);
        const uint8_t *o = frame + Z8_LOCK + i * Z8_STEP;
        unsigned a[2], r[2];
        for (int q = 0; q < 2; q++) {
            double x = (int8_t)o[2 * q], y = (int8_t)o[2 * q + 1];
            double th = atan2(y, x) - s.ref - (q ? -s.twist : s.twist), u = th / PI2; u -= floor(u);
            a[q] = (unsigned)floor(u * LV + 0.5) % LV;
            double rad = hypot(x, y) / RMAX; int ri = rad < 1e-9 ? 3 : (int)floor(-log(rad) / log(phi) + 0.5);
            r[q] = (unsigned)(ri < 0 ? 0 : ri > 3 ? 3 : ri);
        }
        int agree = a[0] == a[1] && r[0] == r[1];                           /* S+ and S- must agree: the check */
        sym[i] = agree ? (uint16_t)(a[0] | r[0] << 7) : 0; bad[i] = (uint8_t)!agree; if (!agree) t->bad_steps++;
        ae4_fire(&c); thw_step(&w);
    }
    t->R = c;
    *gap = moved;
    return m;
}

/* ------------------------------------------------------------- dense steps */

int z8d_cap(int m) { return 2 * m - (m + 7) / 8; }

static uint16_t group_check(const uint16_t *s, int n) {                  /* the ring's own mix over a group's symbols */
    uint8_t b[32]; for (int i = 0; i < n; i++) { b[2 * i] = (uint8_t)s[i]; b[2 * i + 1] = (uint8_t)(s[i] >> 8); }
    uint8_t o[10]; ae4_mix("z8grp", 5, b, (size_t)n * 2, "", 0, o, 10);   /* bytes 0..3 of ae4_mix hardly follow its input: take 8,9 */
    return (uint16_t)((o[8] | o[9] << 8) & 511);
}

static void put_point(uint8_t *o, const stepinfo_t *s, int strand, unsigned sym) {
    static double radtab[4]; static int radok; if (!radok) { for (int q = 0; q < 4; q++) radtab[q] = RMAX * pow(ae_phi(), -(double)q); radok = 1; }   /* the same pow, computed once */
    double th = s->ref + PI2 * (sym & 127) / LV, rad = radtab[(sym >> 7) & 3];
    double tw = strand ? -s->twist : s->twist;
    o[0] = (uint8_t)clip8(rad * cos(th + tw)); o[1] = (uint8_t)clip8(rad * sin(th + tw));
}
static unsigned get_point(const uint8_t *o, const stepinfo_t *s, int strand) {
    double phi = ae_phi(), x = (int8_t)o[0], y = (int8_t)o[1], tw = strand ? -s->twist : s->twist;
    double th = atan2(y, x) - s->ref - tw, u = th / PI2; u -= floor(u);
    unsigned a = (unsigned)floor(u * LV + 0.5) % LV;
    double rad = hypot(x, y) / RMAX; int ri = rad < 1e-9 ? 3 : (int)floor(-log(rad) / log(phi) + 0.5);
    return a | (unsigned)(ri < 0 ? 0 : ri > 3 ? 3 : ri) << 7;
}

size_t z8d_tx(z8_t *t, const uint16_t *sym, int nsym, uint8_t *frame) {
    if (nsym < 0 || nsym > z8d_cap(Z8D_MAXSTEPS)) return 0;                  /* more than a frame holds: refused, never written past the buffer */
    int m = 1; while (z8d_cap(m) < nsym) m++;
    uint16_t g[2 * Z8D_MAXSTEPS]; int k = 0;
    for (int i = 0; i < m; i++) {
        int chk = (i % 8 == 7) || i == m - 1;
        g[2 * i] = k < nsym ? sym[k++] : 0x100;
        if (chk) { int gs = i - i % 8; uint16_t d[16]; int n = 0; for (int j = gs; j < i; j++) { d[n++] = g[2 * j]; d[n++] = g[2 * j + 1]; } d[n++] = g[2 * i]; g[2 * i + 1] = group_check(d, n); }
        else g[2 * i + 1] = k < nsym ? sym[k++] : 0x100;
    }
    stepinfo_t s; thw_t w; thw_init(&w, &t->R); read_th(w.cur, &t->R, &s, 1);
    frame[0] = (uint8_t)s.lock; frame[1] = (uint8_t)(s.lock >> 8);
    for (int i = 0; i < m; i++) {
        if (i) read_th(w.cur, &t->R, &s, 0);
        uint8_t *o = frame + Z8_LOCK + i * Z8_STEP;
        put_point(o, &s, 0, g[2 * i]); put_point(o + 2, &s, 1, g[2 * i + 1]);
        ae4_fire(&t->R); thw_step(&w);
    }
    return Z8_LOCK + (size_t)m * Z8_STEP;
}

int z8d_rx(z8_t *t, const uint8_t *frame, size_t flen, uint16_t *sym, uint8_t *bad, int64_t *gap) {
    if (flen < Z8_LOCK + Z8_STEP || (flen - Z8_LOCK) % Z8_STEP) return -1;
    int m = (int)((flen - Z8_LOCK) / Z8_STEP);
    if (m > Z8D_MAXSTEPS) return -1;                                         /* longer than any frame we send: refused, never written past the buffer */
    uint16_t want = (uint16_t)(frame[0] | frame[1] << 8);
    ae4_xi_t c = t->R; int64_t moved = 0; int locked = lock_of(&c) == want;
    if (!locked) {
        ae4_xi_t f = t->R, b = t->R;
        for (int d = 1; d <= PROBE && !locked; d++) {
            ae4_fire(&f); if (lock_of(&f) == want) { c = f; moved = d; locked = 1; break; }
            ae4_water(&b); if (lock_of(&b) == want) { c = b; moved = -d; locked = 1; break; }
        }
        if (!locked) { t->refused++; return -1; }
        t->healed++;
    }
    if (moved > 0) t->lost_steps += (uint64_t)moved;
    uint16_t g[2 * Z8D_MAXSTEPS]; thw_t w; thw_init(&w, &c);
    for (int i = 0; i < m; i++) {
        stepinfo_t s; read_th(w.cur, &c, &s, 0);
        const uint8_t *o = frame + Z8_LOCK + i * Z8_STEP;
        g[2 * i] = (uint16_t)get_point(o, &s, 0); g[2 * i + 1] = (uint16_t)get_point(o + 2, &s, 1);
        ae4_fire(&c); thw_step(&w);
    }
    int k = 0;
    for (int gs = 0; gs < m; gs += 8) {
        int ge = gs + 7 < m ? gs + 7 : m - 1; uint16_t d[16]; int n = 0;
        for (int j = gs; j < ge; j++) { d[n++] = g[2 * j]; d[n++] = g[2 * j + 1]; }
        d[n++] = g[2 * ge];
        int ok = group_check(d, n) == (g[2 * ge + 1] & 511);
        for (int j = gs; j <= ge; j++) { sym[k] = g[2 * j]; bad[k++] = (uint8_t)!ok; if (j < ge) { sym[k] = g[2 * j + 1]; bad[k++] = (uint8_t)!ok; } }
        if (!ok) t->bad_steps += (uint64_t)(ge - gs + 1);
    }
    t->R = c; *gap = moved;
    return k;
}
