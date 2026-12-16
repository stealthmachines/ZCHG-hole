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
static void read_ring(const ae4_xi_t *r, stepinfo_t *s, int want_lock) {
    uint64_t th[AE4_L]; ae4_theta(r, th);
    s->ref = PI2 * ae4_digit(th, 0) / 4096.0;
    s->octave = (int)(ae4_digit(th, 1) & 7);
    s->twist = s->octave * ae_golden_angle();
    if (want_lock) { int par = ae4_cassini(r); s->lock = (uint16_t)((par & 1) << 15 | (((ae4_digit(th, 2) << 3) | (ae4_digit(th, 3) >> 9)) & 0x7FFF)); }
}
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
    stepinfo_t s; read_ring(&t->R, &s, 1);
    frame[0] = (uint8_t)s.lock; frame[1] = (uint8_t)(s.lock >> 8);
    double phi = ae_phi();
    for (int i = 0; i < m; i++) {
        if (i) read_ring(&t->R, &s, 0);
        unsigned a = sym[i] & 127, r = (sym[i] >> 7) & 3;
        double th = s.ref + PI2 * a / LV, rad = RMAX * pow(phi, -(double)r);        /* TX_B: the radius, and the angle, off the ring */
        uint8_t *o = frame + Z8_LOCK + i * Z8_STEP;
        o[0] = (uint8_t)clip8(rad * cos(th + s.twist)); o[1] = (uint8_t)clip8(rad * sin(th + s.twist));       /* S+ */
        o[2] = (uint8_t)clip8(rad * cos(th - s.twist)); o[3] = (uint8_t)clip8(rad * sin(th - s.twist));       /* S- */
        ae4_fire(&t->R);                                                             /* (A, B) -> (B, A + B) */
    }
    return Z8_LOCK + (size_t)m * Z8_STEP;
}

/* ------------------------------------------------------------------ RX */

static int lock_of(const ae4_xi_t *r) { stepinfo_t s; read_ring(r, &s, 1); return s.lock; }

int z8_rx(z8_t *t, const uint8_t *frame, size_t flen, uint16_t *sym, uint8_t *bad, int64_t *gap) {
    if (flen < Z8_LOCK + Z8_STEP || (flen - Z8_LOCK) % Z8_STEP) return -1;
    int m = (int)((flen - Z8_LOCK) / Z8_STEP);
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
    double phi = ae_phi();
    for (int i = 0; i < m; i++) {
        stepinfo_t s; read_ring(&c, &s, 0);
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
        ae4_fire(&c);
    }
    t->R = c;
    *gap = moved;
    return m;
}
