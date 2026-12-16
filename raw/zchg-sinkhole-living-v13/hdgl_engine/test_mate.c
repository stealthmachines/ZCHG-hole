/*
 * test_mate - two nodes' analog lattices mated through the pipe.
 *
 * Each node runs the lattice of forum topic 1039 (via 1038): 8 strands,
 * each a phase oscillator with natural frequency from the seed list
 * {1.618, 2.618, 3.618, 4.854, 5.618, 6.472, 7.854, 8.314}, dt = phi^-1,
 * read out by quadrant of (theta_j - reference) -> A/C/G/T (2 bits).
 *
 * Sender: the data sets each strand's quadrant for the step (2 bits a
 * strand, 16 bits a step; with --levels 8, 3 bits a strand). All 8 strands
 * sound together as ONE summed wave, x[m] = sum_j A cos(theta_j + w_j m).
 * Its M samples are spread across packets (interleaved over a group).
 *
 * Receiver: its own lattice runs the same reference (never sent). Each
 * strand is a phase-locked oscillator: it accumulates the correlation of
 * the samples that arrived with its own frequency and pulls its phase to
 * them (Kuramoto pull, gain K). Loss removes samples, not strands or steps;
 * nothing is sent again. Data is read from the receiver's own strand phases.
 */
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define STR 8
static const double SEED[STR] = { 1.618, 2.618, 3.618, 4.854, 5.618, 6.472, 7.854, 8.314 };
static uint64_t rs = 1;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* strand j's frequency in cycles per step: distinct bins so the summed wave separates */
static double freq(int j) { return (double)(j + 1); }

static void run(int M, int levels, double loss, int P) {
    const double phi = (1 + sqrt(5)) / 2, dt = 1 / phi;
    int bits = levels == 16 ? 4 : levels == 8 ? 3 : 2;
    enum { STEPS = 4096 };
    const int G = 32;                                 /* steps a group, spread over P packets */
    long sym = 0, err = 0, berr = 0, lostp = 0, np = 0;
    double net = 0, energy = 0;            /* the wave's sum over each step (its momentum) and its energy */
    static int8_t wave[32][256];
    static unsigned data[32][STR];
    double ref[STR] = { 0 };                          /* the shared reference, both ends, never sent */
    double rx_theta[STR] = { 0 };
    rs = 99;
    for (int g = 0; g < STEPS / G; g++) {
        for (int s = 0; s < G; s++) {
            for (int j = 0; j < STR; j++) ref[j] += 2 * M_PI * SEED[j] * dt;   /* lattice advance */
            double th[STR];
            for (int j = 0; j < STR; j++) {
                data[s][j] = (unsigned)(rnd() % (unsigned)levels);
                th[j] = ref[j] + 2 * M_PI * (data[s][j] + 0.5) / levels;
            }
            for (int m = 0; m < M; m++) {
                double x = 0;
                for (int j = 0; j < STR; j++) x += cos(th[j] + 2 * M_PI * freq(j) * m / M);
                long q = lround(x * 127.0 / STR * 2.2);
                wave[s][m] = (int8_t)(q > 127 ? 127 : q < -127 ? -127 : q);
            }
            { double sum = 0; for (int m = 0; m < M; m++) { double x = 0; for (int j = 0; j < STR; j++) x += cos(th[j] + 2 * M_PI * freq(j) * m / M); sum += x; energy += x * x; } net += fabs(sum); }
        }
        bool arrived[64];
        for (int p = 0; p < P; p++) { arrived[p] = (double)(rnd() % 100000) / 1e5 >= loss; np++; lostp += !arrived[p]; }
        /* receiver re-runs the same reference for the group */
        static double rref[STR]; if (g == 0) for (int j = 0; j < STR; j++) rref[j] = 0;
        for (int s = 0; s < G; s++) {
            for (int j = 0; j < STR; j++) rref[j] += 2 * M_PI * SEED[j] * dt;
            /* the receiver's strands settle together on the one wave that best
             * fits the samples that arrived (least squares over all 8 strands) */
            double A[2 * STR][2 * STR + 1] = { { 0 } };
            int n = 0;
            for (int m = 0; m < M; m++) {
                if (!arrived[(s * M + m) % P]) continue;
                double b[2 * STR];
                for (int j = 0; j < STR; j++) {
                    double ph = 2 * M_PI * freq(j) * m / M;
                    b[2 * j] = cos(ph); b[2 * j + 1] = -sin(ph);
                }
                for (int r = 0; r < 2 * STR; r++) {
                    for (int c = 0; c < 2 * STR; c++) A[r][c] += b[r] * b[c];
                    A[r][2 * STR] += b[r] * wave[s][m];
                }
                n++;
            }
            for (int r = 0; r < 2 * STR; r++) A[r][r] += 1e-6;  /* a strand the samples cannot see stays at rest */
            for (int c = 0; c < 2 * STR; c++)
                for (int r = c + 1; r < 2 * STR; r++) {
                    double f = A[r][c] / A[c][c];
                    for (int k = c; k <= 2 * STR; k++) A[r][k] -= f * A[c][k];
                }
            double u[2 * STR];
            for (int r = 2 * STR - 1; r >= 0; r--) {
                double t = A[r][2 * STR];
                for (int k = r + 1; k < 2 * STR; k++) t -= A[r][k] * u[k];
                u[r] = t / A[r][r];
            }
            for (int j = 0; j < STR; j++) rx_theta[j] = n ? atan2(u[2 * j + 1], u[2 * j]) : rref[j];
            for (int j = 0; j < STR; j++) {
                double d = fmod(rx_theta[j] - rref[j], 2 * M_PI); if (d < 0) d += 2 * M_PI;
                unsigned got = (unsigned)(d / (2 * M_PI) * levels) % (unsigned)levels;
                sym++; err += got != data[s][j];
                unsigned x = got ^ data[s][j]; berr += __builtin_popcount(x ^ (x >> 1));
            }
        }
    }
    double data_bytes = (double)sym * bits / 8, wire = (double)STEPS * M + (double)np * 32;
    printf("M=%3d samples/step  %d bits/strand  %d packets/group  loss %4.1f%% (%ld/%ld)  strand-symbol errors %6.3f%%  "
           "%5.2f wire B per data B  net sum per step %.1e (energy %.0f)\n", M, bits, P, 100 * loss, lostp, np, 100.0 * err / sym, wire / data_bytes, net / STEPS, energy / STEPS);
}

int main(void) {
    const double L[4] = { 0, 0.05, 0.2, 0.5 };
    for (int i = 0; i < 4; i++) run(16, 4, L[i], 16);
    for (int i = 0; i < 4; i++) run(16, 8, L[i], 16);
    for (int i = 0; i < 4; i++) run(32, 8, L[i], 16);
    for (int i = 0; i < 4; i++) run(32, 16, L[i], 16);
    for (int i = 0; i < 4; i++) run(64, 16, L[i], 16);
    return 0;
}
