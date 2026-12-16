/* tools/static_bench.c - the white-noise carrier of hdgl_static.h on the
 * Tafel-wire frames, measured as the post measures it: spectral flatness,
 * comodulation across bands, atom identification from the energy
 * envelope, the plain-white negative control; and the rate it gives.
 *   static_bench [trials]
 */
#define _GNU_SOURCE
#include "hdgl_static.h"
#include "hdgl_wire.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fft(double *re, double *im, int n) {
    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) { double t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t; }
    }
    for (int len = 2; len <= n; len <<= 1) {
        double ang = -2 * M_PI / len;
        for (int i = 0; i < n; i += len)
            for (int j = 0; j < len / 2; j++) {
                double wr = cos(ang * j), wi = sin(ang * j);
                double ur = re[i + j], ui = im[i + j];
                double vr = re[i + j + len / 2] * wr - im[i + j + len / 2] * wi;
                double vi = re[i + j + len / 2] * wi + im[i + j + len / 2] * wr;
                re[i + j] = ur + vr; im[i + j] = ui + vi;
                re[i + j + len / 2] = ur - vr; im[i + j + len / 2] = ui - vi;
            }
    }
}

/* spectral flatness in dB over the whole signal (0 dB = white) */
static double sfm(const double *x, int n) {
    static double re[1 << 16], im[1 << 16];
    for (int i = 0; i < n; i++) { re[i] = x[i]; im[i] = 0; }
    fft(re, im, n);
    double lg = 0, mean = 0; int c = 0;
    for (int k = 5; k < n / 2; k++) { double p = re[k] * re[k] + im[k] * im[k]; lg += log(p + 1e-30); mean += p; c++; }
    return 10 * log10(exp(lg / c) / (mean / c));
}

/* mean pairwise correlation of the band energy envelopes (post: 6 bands 500-3900 Hz at fs 8000) */
static double comod(const double *x, int n) {
    enum { FR = 256, HOP = 128, NB = 6 };
    const double edge[NB + 1] = { 500, 707, 1000, 1414, 2000, 2828, 3900 };
    int T = (n - FR) / HOP + 1;
    static double E[NB][1024];
    for (int t = 0; t < T; t++) {
        double re[FR], im[FR];
        for (int i = 0; i < FR; i++) { re[i] = x[t * HOP + i] * (0.5 - 0.5 * cos(2 * M_PI * i / (FR - 1))); im[i] = 0; }
        fft(re, im, FR);
        for (int b = 0; b < NB; b++) {
            double a = 0;
            for (int k = 0; k <= FR / 2; k++) { double f = k * 8000.0 / FR; if (f >= edge[b] && f < edge[b + 1]) a += re[k] * re[k] + im[k] * im[k]; }
            E[b][t] = a;
        }
    }
    double c = 0; int np = 0;
    for (int a = 0; a < NB; a++) for (int b = a + 1; b < NB; b++) {
        double ma = 0, mb = 0, saa = 0, sbb = 0, sab = 0;
        for (int t = 0; t < T; t++) { ma += E[a][t]; mb += E[b][t]; }
        ma /= T; mb /= T;
        for (int t = 0; t < T; t++) { double u = E[a][t] / ma - 1, v = E[b][t] / mb - 1; saa += u * u; sbb += v * v; sab += u * v; }
        c += sab / sqrt(saa * sbb + 1e-30); np++;
    }
    return c / np;
}

static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }

int main(int argc, char **argv) {
    int trials = argc > 1 ? atoi(argv[1]) : 300;
    double eq = argc > 2 ? atof(argv[2]) : 0.97;
    static hdgl_atom_lib_t lib;
    hdgl_atom_lib_init(&lib);
    uint64_t rng = 0x243F6A8885A308D3ULL;
    printf("library: %zu atoms\n", lib.count);

    for (int cells = 16; cells <= 128; cells *= 2) {
        static hdgl_static_t st;
        hdgl_static_init(&st, &lib, cells, eq);
        hdgl_wire_t tx, rx;
        hdgl_wire_init(&tx, "static-bench-secret", 19, 5); hdgl_wire_init(&rx, "static-bench-secret", 19, 5);
        int wrong = 0, lost = 0; double r2s = 0;
        for (int t = 0; t < trials; t++) {
            size_t v = xs(&rng) % st.n_alpha, atom = st.alphabet[v];
            double shift = hdgl_static_shift(hdgl_omega_to_theta(&tx.xi));      /* the lattice's own phase */
            static uint8_t got[HDGL_STATIC_CELLS_MAX][HDGL_STATIC_SAMPLES];
            double rshift = hdgl_static_shift(hdgl_omega_to_theta(&rx.xi));
            for (int k = 0; k < cells; k++) {
                uint8_t noise[HDGL_STATIC_SAMPLES], fr[HDGL_WIRE_FRAME], back[HDGL_WIRE_PAYLOAD];
                hdgl_static_frame(&st, atom, shift, k, &rng, noise);
                hdgl_wire_seal(&tx, noise, HDGL_STATIC_SAMPLES, fr);
                int n = hdgl_wire_open(&rx, fr, back);
                if (n != HDGL_STATIC_SAMPLES) { lost++; memset(got[k], 0, sizeof got[k]); } else memcpy(got[k], back, HDGL_STATIC_SAMPLES);
            }
            double r2;
            size_t atom_h = hdgl_static_read(&st, rshift, (const uint8_t (*)[HDGL_STATIC_SAMPLES])got, &r2);
            wrong += atom_h != atom; r2s += r2;
        }
        double bits_per_frame = (double)st.bits / cells;
        printf("cells %3d frames/atom: alphabet %2zu classes = %d bits/atom | identified %d/%d wrong, %d frames lost, envelope R2 %.2f | "
               "%.4f bits per 256 B frame, wire %.0fx the data\n", cells, st.n_alpha, st.bits, wrong, trials, lost, r2s / trials,
               bits_per_frame, 256.0 * 8 / bits_per_frame);
    }

    /* white and flat, the post's tests */
    static hdgl_static_t st; hdgl_static_init(&st, &lib, 64, eq);
    int frames = 64, n = frames * HDGL_STATIC_SAMPLES;                       /* 15,680 samples */
    static double w[1 << 14], xm[1 << 14], per[1 << 14];
    for (int t = 0; t < 4; t++) {
        uint8_t f[HDGL_STATIC_SAMPLES];
        for (int k = 0; k < frames; k++) {
            size_t a = st.alphabet[(size_t)(xs(&rng) % st.n_alpha)];
            hdgl_static_frame(&st, 0, 0, k, &rng, f);                         /* atom 0: flat = plain white */
            for (int i = 0; i < HDGL_STATIC_SAMPLES; i++) w[k * HDGL_STATIC_SAMPLES + i] = (int8_t)f[i];
            if (t == 0) {
                hdgl_static_frame(&st, st.alphabet[st.n_alpha / 2], 0.31, k, &rng, f);
                for (int i = 0; i < HDGL_STATIC_SAMPLES; i++) xm[k * HDGL_STATIC_SAMPLES + i] = (int8_t)f[i];
                hdgl_static_frame(&st, a, 0.0, k, &rng, f);
                for (int i = 0; i < HDGL_STATIC_SAMPLES; i++) per[k * HDGL_STATIC_SAMPLES + i] = (int8_t)f[i];
            }
        }
        if (t) break;
    }
    int N = 1 << 13;                                                           /* power of two inside the signal */
    printf("\nflatness (SFM, 0 dB = white) and comodulation over 6 bands (n=%d samples)\n", N);
    printf("  plain white (flat atom)            SFM %6.2f dB  comodulation %5.2f\n", sfm(w, N), comod(w, n));
    printf("  white x library atom (modulated)   SFM %6.2f dB  comodulation %5.2f\n", sfm(xm, N), comod(xm, n));
    (void)per;

    /* negative control: plain white into the pursuit */
    {
        double r2s = 0; int cells = 64; static uint8_t got[HDGL_STATIC_CELLS_MAX][HDGL_STATIC_SAMPLES];
        static hdgl_static_t s2; hdgl_static_init(&s2, &lib, cells, eq);
        for (int t = 0; t < 100; t++) {
            for (int k = 0; k < cells; k++) hdgl_static_frame(&s2, 0, 0, k, &rng, got[k]);
            double r2; hdgl_static_read(&s2, 0, (const uint8_t (*)[HDGL_STATIC_SAMPLES])got, &r2); r2s += r2;
        }
        printf("  plain white into the pursuit: best-atom R2 %.3f (chance level)\n", r2s / node A);
    }
    return 0;
}
