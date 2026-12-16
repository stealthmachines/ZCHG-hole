/* hdgl_mate.c - see hdgl_mate.h */
#include "hdgl_mate.h"
#include "hdgl_sha256.h"
#include <math.h>
#include <string.h>

static const double SEED[8] = { 1.618, 2.618, 3.618, 4.854, 5.618, 6.472, 7.854, 8.314 };

#define R_LO 0.3                                               /* 1039: r_dim in [0.3, 1.0] */
#define R_HI 1.0

static unsigned ungray(unsigned g) { unsigned v = g; while (g >>= 1) v ^= g; return v; }
static unsigned gray(unsigned v) { return v ^ (v >> 1); }
static double level(const hdgl_mate_t *c, unsigned k) { return c->R == 1 ? R_HI : R_LO + (R_HI - R_LO) * k / (c->R - 1); }

int hdgl_mate_init(hdgl_mate_t *c, int M, int S, int L, int R) {
    if (M < 4 || M > MATE_MAXM || S < 1 || S > MATE_MAXS || 2 * S >= M || L < 2 || (L & (L - 1)) || R < 1 || (R & (R - 1)))
        return -1;
    c->M = M; c->S = S; c->L = L; c->R = R;
    c->pbits = c->abits = 0;
    while ((1 << c->pbits) < L) c->pbits++;
    while ((1 << c->abits) < R) c->abits++;
    c->bits = c->pbits + c->abits;
    c->Q = 0;
    c->keyed = false;
    /* keep the summed wave inside 8 bits: its spread grows as sqrt(S) */
    c->gain = 127.0 / (3.2 * sqrt(S / 2.0));
    return 0;
}

int hdgl_mate_init_grid(hdgl_mate_t *c, int M, int S, int Q) {
    if (hdgl_mate_init(c, M, S, 2, 1) != 0 || Q < 2 || (Q & (Q - 1))) return -1;
    c->Q = Q;
    int q = 0;
    while ((1 << q) < Q) q++;
    c->pbits = q; c->abits = q; c->bits = 2 * q;
    return 0;
}

static double gridv(const hdgl_mate_t *c, unsigned i) { return ((double)i - (c->Q - 1) / 2.0) / ((c->Q - 1) / 2.0); }

int hdgl_mate_step_bits(const hdgl_mate_t *c) { return c->S * c->bits; }

double hdgl_mate_ref(int j, uint64_t n) {
    const double dt = 2.0 / (1.0 + sqrt(5.0));                    /* phi^-1 */
    double f = SEED[j % 8] * (1.0 + (j / 8) * dt);                /* the 8 seeds, then their phi-shifted octaves */
    double x = fmod(f * dt * (double)n, 1.0);
    /* and a spread both lattices draw alike, so that no data pattern lines the
     * strands up into one peak (the summed wave then keeps inside 8 bits) */
    uint64_t z = n * 0x9E3779B97F4A7C15ULL + (uint64_t)j * 0xD1B54A32D192ED03ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z ^= z >> 31;
    x += (double)(z >> 11) / 9007199254740992.0;
    return 2 * M_PI * fmod(x, 1.0);
}

static double freq(int j) { return (double)(j + 1); }

/* the shared spread of the values too: both lattices turn strand j's value at
 * step n by the same draw, so runs of equal bytes (padding, text) do not all
 * land on the same point and pile the strands up into one clipped peak */
/* keyed spreads: 128 bytes a step from HMAC-SHA256(key, n | i), i = 0..3;
 * bytes 2j..2j+1 turn strand j's value, bytes 64+2j..65+2j its phase */
static const uint8_t *step_pad(const hdgl_mate_t *c, uint64_t n) {
    static uint8_t pad[128], key[32];
    static uint64_t last_n;
    static bool have;
    if (have && last_n == n && !memcmp(key, c->key, 32)) return pad;
    uint8_t msg[9];
    for (int i = 0; i < 8; i++) msg[i] = (uint8_t)(n >> (8 * i));
    for (int i = 0; i < 4; i++) { msg[8] = (uint8_t)i; hdgl_hmac_sha256(c->key, 32, msg, 9, pad + 32 * i); }
    memcpy(key, c->key, 32); last_n = n; have = true;
    return pad;
}

int hdgl_mate_key(hdgl_mate_t *c, const uint8_t key[32]) {
    if (c->S > 32) return -1;
    memcpy(c->key, key, 32); c->keyed = true;
    return 0;
}

static double ref_c(const hdgl_mate_t *c, int j, uint64_t n) {
    if (!c->keyed) return hdgl_mate_ref(j, n);
    const uint8_t *p = step_pad(c, n);
    double x = (double)(p[64 + 2 * j] | p[65 + 2 * j] << 8) / 65536.0;
    return hdgl_mate_ref(j, n) + 2 * M_PI * x;
}

static unsigned vspread(int j, uint64_t n, int bits) {
    uint64_t z = n * 0xD6E8FEB86659FD93ULL + (uint64_t)(j + 1) * 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 32)) * 0xD6E8FEB86659FD93ULL;
    z ^= z >> 32;
    return (unsigned)z & ((1u << bits) - 1);
}

static unsigned vspread_c(const hdgl_mate_t *c, int j, uint64_t n) {
    if (!c->keyed) return vspread(j, n, c->bits);
    const uint8_t *p = step_pad(c, n);
    return (unsigned)(p[2 * j] | p[2 * j + 1] << 8) & ((1u << c->bits) - 1);
}

void hdgl_mate_encode(const hdgl_mate_t *c, uint64_t n, const unsigned *sym, int8_t *x) {
    double th[MATE_MAXS], amp[MATE_MAXS];
    unsigned sv[MATE_MAXS];
    for (int j = 0; j < c->S; j++) sv[j] = sym[j] ^ vspread_c(c, j, n);
    sym = sv;
    if (c->Q) {                                                    /* grid: (a, b) turned by the shared reference */
        for (int j = 0; j < c->S; j++) {
            double a = gridv(c, ungray(sym[j] & ((1u << c->pbits) - 1))) * 0.75;
            double b = gridv(c, ungray(sym[j] >> c->pbits & ((1u << c->abits) - 1))) * 0.75;
            th[j] = ref_c(c, j, n) + atan2(b, a);
            amp[j] = hypot(a, b);
        }
    } else
    for (int j = 0; j < c->S; j++) {
        unsigned p = ungray(sym[j] & ((1u << c->pbits) - 1)), a = ungray(sym[j] >> c->pbits & ((1u << c->abits) - 1));
        th[j] = ref_c(c, j, n) + 2 * M_PI * (p + 0.5) / c->L;
        amp[j] = level(c, a);
    }
    for (int m = 0; m < c->M; m++) {
        double y = 0;
        for (int j = 0; j < c->S; j++) y += amp[j] * cos(th[j] + 2 * M_PI * freq(j) * m / c->M);
        long q = lround(y * c->gain);
        x[m] = (int8_t)(q > 127 ? 127 : q < -127 ? -127 : q);
    }
}

int hdgl_mate_decode(const hdgl_mate_t *c, uint64_t n, const int8_t *x, const bool *have, unsigned *sym) {
    enum { U = 2 * MATE_MAXS };
    const int u = 2 * c->S;
    static double A[U][U + 1];
    double v[U];
    int used = 0;
    for (int m = 0; m < c->M; m++) used += have[m];
    if (used == c->M) {
        /* every sample arrived: the strands are orthogonal over the whole
         * step, so each one is read straight off the wave */
        static double ct[MATE_MAXM][MATE_MAXS], st[MATE_MAXM][MATE_MAXS];
        static int tM, tS;
        if (tM != c->M || tS != c->S) {
            for (int m = 0; m < c->M; m++)
                for (int j = 0; j < c->S; j++) { double ph = 2 * M_PI * freq(j) * m / c->M; ct[m][j] = cos(ph); st[m][j] = sin(ph); }
            tM = c->M; tS = c->S;
        }
        for (int j = 0; j < u; j++) v[j] = 0;
        for (int m = 0; m < c->M; m++) {
            double y = x[m] / c->gain;
            for (int j = 0; j < c->S; j++) { v[2 * j] += y * ct[m][j]; v[2 * j + 1] -= y * st[m][j]; }
        }
        for (int j = 0; j < u; j++) v[j] *= 2.0 / c->M;
        goto read;
    }
    used = 0;
    for (int r = 0; r < u; r++) memset(A[r], 0, sizeof(double) * (size_t)(u + 1));
    for (int m = 0; m < c->M; m++) {
        if (!have[m]) continue;
        double b[U];
        for (int j = 0; j < c->S; j++) {
            double ph = 2 * M_PI * freq(j) * m / c->M;
            b[2 * j] = cos(ph); b[2 * j + 1] = -sin(ph);
        }
        double y = x[m] / c->gain;
        for (int r = 0; r < u; r++) {
            for (int k = 0; k < u; k++) A[r][k] += b[r] * b[k];
            A[r][u] += b[r] * y;
        }
        used++;
    }
    for (int r = 0; r < u; r++) A[r][r] += 1e-3;                 /* a strand the samples cannot see rests */
    for (int col = 0; col < u; col++)
        for (int r = col + 1; r < u; r++) {
            double f = A[r][col] / A[col][col];
            if (f == 0) continue;
            for (int k = col; k <= u; k++) A[r][k] -= f * A[col][k];
        }
    for (int r = u - 1; r >= 0; r--) {
        double t = A[r][u];
        for (int k = r + 1; k < u; k++) t -= A[r][k] * v[k];
        v[r] = t / A[r][r];
    }
read:
    if (c->Q) {
        for (int j = 0; j < c->S; j++) {
            double ref = ref_c(c, j, n), co = cos(ref), si = sin(ref);
            double a = (v[2 * j] * co + v[2 * j + 1] * si) / 0.75, b = (v[2 * j + 1] * co - v[2 * j] * si) / 0.75;
            long ia = lround(a * ((c->Q - 1) / 2.0) + (c->Q - 1) / 2.0), ib = lround(b * ((c->Q - 1) / 2.0) + (c->Q - 1) / 2.0);
            ia = ia < 0 ? 0 : ia >= c->Q ? c->Q - 1 : ia; ib = ib < 0 ? 0 : ib >= c->Q ? c->Q - 1 : ib;
            sym[j] = (gray((unsigned)ia) | gray((unsigned)ib) << c->pbits) ^ vspread_c(c, j, n);
        }
        return used;
    }
    for (int j = 0; j < c->S; j++) {
        double d = atan2(v[2 * j + 1], v[2 * j]) - ref_c(c, j, n);
        d = fmod(d, 2 * M_PI); if (d < 0) d += 2 * M_PI;
        unsigned p = (unsigned)(d / (2 * M_PI) * c->L) % (unsigned)c->L, a = 0;
        double r = hypot(v[2 * j], v[2 * j + 1]);                 /* the strand's amplitude as heard */
        if (c->R > 1) {
            double t = (r - R_LO) / (R_HI - R_LO) * (c->R - 1);
            long k = lround(t);
            a = (unsigned)(k < 0 ? 0 : k >= c->R ? c->R - 1 : k);
        }
        sym[j] = (gray(p) | gray(a) << c->pbits) ^ vspread_c(c, j, n);
    }
    return used;
}
