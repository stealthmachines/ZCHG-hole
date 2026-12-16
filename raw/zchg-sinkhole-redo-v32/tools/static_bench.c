/* tools/static_bench.c - the wave carrier of hdgl_wavecar.h on the Tafel
 * wire frames: what the noise looks like (flatness, comodulation), how many
 * bits it carries and how many it gets wrong, over the real wire code.
 *   static_bench [blocks]
 */
#define _GNU_SOURCE
#include "hdgl_wavecar.h"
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

static double sfm(const double *x, int n) {                         /* spectral flatness, dB; 0 = white */
    static double re[1 << 14], im[1 << 14];
    for (int i = 0; i < n; i++) { re[i] = x[i]; im[i] = 0; }
    fft(re, im, n);
    double lg = 0, mean = 0; int c = 0;
    for (int k = 5; k < n / 2; k++) { double p = re[k] * re[k] + im[k] * im[k]; lg += log(p + 1e-30); mean += p; c++; }
    return 10 * log10(exp(lg / c) / (mean / c));
}

static double comod(const double *x, int n) {                       /* mean correlation of 6 band energies */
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

static void run(int cells, int S, int L, double depth, int blocks, uint64_t *rng) {
    hdgl_wc_t c; if (hdgl_wc_init(&c, cells, S, L, depth)) { printf("bad shape\n"); return; }
    hdgl_wire_t tx, rx;
    hdgl_wire_init(&tx, "static-bench-secret", 19, 5); hdgl_wire_init(&rx, "static-bench-secret", 19, 5);
    long bits = 0, bad = 0; int lost = 0;
    static uint8_t got[HDGL_WC_CELLS_MAX][HDGL_WC_SAMPLES];
    for (int t = 0; t < blocks; t++) {
        unsigned sym[HDGL_WC_STRANDS_MAX], back[HDGL_WC_STRANDS_MAX];
        double rt[HDGL_WC_STRANDS_MAX], rr[HDGL_WC_STRANDS_MAX];
        for (int j = 0; j < S; j++) sym[j] = (unsigned)(xs(rng) % (unsigned)L);
        hdgl_wc_refs(&c, &tx.xi, rt);                                         /* the lattice's phase, both ends */
        hdgl_wc_refs(&c, &rx.xi, rr);
        for (int k = 0; k < cells; k++) {
            uint8_t noise[HDGL_WC_SAMPLES], fr[HDGL_WIRE_FRAME], b[HDGL_WIRE_PAYLOAD];
            hdgl_wc_frame(&c, sym, rt, k, rng, noise);
            hdgl_wire_seal(&tx, noise, HDGL_WC_SAMPLES, fr);
            int n = hdgl_wire_open(&rx, fr, b);
            if (n != HDGL_WC_SAMPLES) { lost++; memset(got[k], 0, sizeof got[k]); } else memcpy(got[k], b, HDGL_WC_SAMPLES);
        }
        hdgl_wc_read(&c, rr, (const uint8_t (*)[HDGL_WC_SAMPLES])got, back, NULL);
        for (int j = 0; j < S; j++) { bad += __builtin_popcount(sym[j] ^ back[j]); bits += c.pbits; }
    }
    double bpf = (double)hdgl_wc_bits(&c) / cells;
    printf("cells %3d  %2d strands x %2d phases (%3d bits/block, depth %.2f) | wrong bits %6.3f%% of %ld, %d frames lost | "
           "%.3f bits per 256 B frame, wire %.0fx the data\n", cells, S, L, hdgl_wc_bits(&c), depth, 100.0 * bad / bits, bits, lost,
           bpf, 256.0 * 8 / bpf);
}

int main(int argc, char **argv) {
    int blocks = argc > 1 ? atoi(argv[1]) : 200;
    uint64_t rng = 0x243F6A8885A308D3ULL;
    int cfg[][3] = { {32, 6, 8}, {32, 8, 8}, {32, 10, 8}, {32, 12, 4}, {32, 14, 4}, {64, 16, 8}, {64, 20, 8}, {64, 24, 4}, {64, 28, 4}, {64, 28, 8}, {64, 28, 16}, {128, 40, 8}, {128, 56, 8}, {128, 60, 16} };
    for (double d = 0.9; d <= 0.95; d += 1.0)
        for (size_t i = 0; i < sizeof cfg / sizeof cfg[0]; i++) run(cfg[i][0], cfg[i][1], cfg[i][2], d, blocks, &rng);

    /* flat and white: a plain noise block against a wave-modulated one */
    hdgl_wc_t c; hdgl_wc_init(&c, 64, 6, 8, 0.9);
    static double w[1 << 14], xm[1 << 14];
    unsigned sym[6] = { 1, 5, 2, 7, 0, 3 }, zero[6] = { 0 };
    double ref[HDGL_WC_STRANDS_MAX] = { 0.3, 1.1, 2.0, 0.7, 4.0, 5.1 };
    hdgl_wc_t flat = c; flat.depth = 0;                                       /* depth 0: plain white */
    int n = 64 * HDGL_WC_SAMPLES;
    for (int k = 0; k < 64; k++) {
        uint8_t f[HDGL_WC_SAMPLES];
        hdgl_wc_frame(&flat, zero, ref, k, &rng, f);
        for (int i = 0; i < HDGL_WC_SAMPLES; i++) w[k * HDGL_WC_SAMPLES + i] = (int8_t)f[i];
        hdgl_wc_frame(&c, sym, ref, k, &rng, f);
        for (int i = 0; i < HDGL_WC_SAMPLES; i++) xm[k * HDGL_WC_SAMPLES + i] = (int8_t)f[i];
    }
    int N = 1 << 13;
    printf("\nflatness (SFM, 0 dB = white) and comodulation over 6 bands\n");
    printf("  plain white                        SFM %6.2f dB  comodulation %5.2f\n", sfm(w, N), comod(w, n));
    printf("  white x waves (modulated)          SFM %6.2f dB  comodulation %5.2f\n", sfm(xm, N), comod(xm, n));
    return 0;
}
