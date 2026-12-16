/* hdgl_wavecar.c - see include/hdgl_wavecar.h */
#include "hdgl_wavecar.h"
#include <math.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static unsigned gray(unsigned v) { return v ^ (v >> 1); }
static unsigned ungray(unsigned g) { unsigned v = 0; for (; g; g >>= 1) v ^= g; return v; }

int hdgl_wc_init(hdgl_wc_t *c, int cells, int strands, int levels, double depth) {
    if (cells < 4 || cells > HDGL_WC_CELLS_MAX || strands < 1 || strands > HDGL_WC_STRANDS_MAX || 2 * strands >= cells) return -1;
    if (levels < 2 || (levels & (levels - 1))) return -1;
    c->cells = cells; c->S = strands; c->L = levels; c->depth = depth;
    c->pbits = 0;
    while ((1 << c->pbits) < levels) c->pbits++;
    return 0;
}

void hdgl_wc_refs(const hdgl_wc_t *c, const hdgl_xi_t *xi, double ref[HDGL_WC_STRANDS_MAX]) {
    hdgl_xi_t x = *xi;
    for (int j = 0; j < c->S; j++) {
        ref[j] = hdgl_theta_radians(hdgl_omega_to_theta(&x));
        hdgl_fire_step(&x);
    }
}

/* m at frame k: 1 + depth * sum of the strand waves, each strand's amplitude depth/sqrt(S) */
static double modulator(const hdgl_wc_t *c, const unsigned *sym, const double *ref, int k) {
    double y = 0, amp = c->depth / sqrt((double)c->S);
    for (int j = 0; j < c->S; j++) {
        double ph = ref[j] + 2 * M_PI * (ungray(sym[j]) + 0.5) / c->L;
        y += cos(2 * M_PI * (j + 1) * ((double)k + 0.5) / c->cells + ph);
    }
    double m = 1.0 + amp * y;
    return m < 0.05 ? 0.05 : m;                       /* never a dead carrier */
}

static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double unif(uint64_t *r) { return ((double)(xs(r) >> 11) + 0.5) / 9007199254740992.0; }

void hdgl_wc_frame(const hdgl_wc_t *c, const unsigned *sym, const double *ref, int k, uint64_t *rng,
                   uint8_t out[HDGL_WC_SAMPLES]) {
    double sd = 30.0 * sqrt(modulator(c, sym, ref, k));                      /* variance follows m */
    for (int i = 0; i < HDGL_WC_SAMPLES; i += 2) {                           /* Box-Muller */
        double a = sqrt(-2.0 * log(unif(rng))), b = 2 * M_PI * unif(rng);
        double g[2] = { a * cos(b), a * sin(b) };
        for (int j = 0; j < 2 && i + j < HDGL_WC_SAMPLES; j++) {
            double v = floor(sd * g[j] + 0.5);
            if (v > 127) v = 127;
            if (v < -127) v = -127;
            out[i + j] = (uint8_t)(int8_t)v;
        }
    }
}

void hdgl_wc_read(const hdgl_wc_t *c, const double *ref, const uint8_t (*frames)[HDGL_WC_SAMPLES],
                  unsigned *sym, double *amp) {
    double e[HDGL_WC_CELLS_MAX], mean = 0;
    for (int k = 0; k < c->cells; k++) {
        double a = 0;
        for (int i = 0; i < HDGL_WC_SAMPLES; i++) { double v = (int8_t)frames[k][i]; a += v * v; }
        e[k] = a / HDGL_WC_SAMPLES; mean += e[k];
    }
    mean /= c->cells;
    if (mean < 1e-9) mean = 1e-9;
    double scale = sqrt((double)c->S) / c->depth;
    for (int j = 0; j < c->S; j++) {
        double cs = 0, sn = 0;
        for (int k = 0; k < c->cells; k++) {
            double w = 2 * M_PI * (j + 1) * ((double)k + 0.5) / c->cells, d = e[k] / mean - 1.0;
            cs += d * cos(w); sn += d * sin(w);
        }
        cs *= 2.0 / c->cells; sn *= 2.0 / c->cells;                            /* m - 1 = A cos(w + psi): cs = A cos psi, sn = -A sin psi */
        double psi = atan2(-sn, cs) - ref[j];
        double u = psi / (2 * M_PI);
        u -= floor(u);
        int lvl = (int)floor(u * c->L);                                       /* level d sits at (d + 0.5)/L */
        if (lvl >= c->L) lvl = c->L - 1;
        sym[j] = gray((unsigned)lvl);
        if (amp) amp[j] = hypot(cs, sn) * scale;
    }
}
