/* test_matecodec - hdgl_mate shapes: bit errors vs packet loss, wire per data byte */
#include "hdgl_mate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P 16
#define G 32
static uint64_t rs = 1;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static void run(int M, int S, int L, int R, double loss) {
    hdgl_mate_t c;
    if (R == 0 ? hdgl_mate_init_grid(&c, M, S, L) : hdgl_mate_init(&c, M, S, L, R)) { printf("bad shape\n"); return; }
    if (getenv("GAINX")) c.gain *= atof(getenv("GAINX"));
    enum { GROUPS = 128 };
    static int8_t x[G][MATE_MAXM];
    static unsigned sym[G][MATE_MAXS];
    long berr = 0, bits = 0, lost = 0;
    rs = 4242;
    for (int g = 0; g < GROUPS; g++) {
        for (int s = 0; s < G; s++) {
            for (int j = 0; j < S; j++) sym[s][j] = (unsigned)(rnd() % (1u << c.bits));
            hdgl_mate_encode(&c, (uint64_t)(g * G + s), sym[s], x[s]);
        }
        bool arrived[P];
        for (int p = 0; p < P; p++) { arrived[p] = (double)(rnd() % 100000) / 1e5 >= loss; lost += !arrived[p]; }
        for (int s = 0; s < G; s++) {
            bool have[MATE_MAXM];
            for (int m = 0; m < M; m++) have[m] = arrived[(s * 7 + m) % P];
            unsigned got[MATE_MAXS];
            hdgl_mate_decode(&c, (uint64_t)(g * G + s), x[s], have, got);
            for (int j = 0; j < S; j++) {
                berr += __builtin_popcount(got[j] ^ sym[s][j]);
            }
            bits += S * c.bits;
        }
    }
    double wire = (double)GROUPS * (G * M + P * (16 + 28));
    printf("M=%3d S=%2d L=%2d R=%d (%3d bits/step)  loss %4.1f%% (%4ld/%d pk)  bit errors %7.4f%%  wire %5.2fx the data\n",
           M, S, L, R, S * c.bits, 100 * loss, lost, GROUPS * P, 100.0 * berr / bits, wire / (bits / 8.0));
}

int main(void) {
    /* R = 0: grid mode, L = Q */
    const int shapes[][4] = { { 64, 20, 16, 8 }, { 64, 31, 32, 0 } };
    const double L[3] = { 0, 0.01, 0.05 };
    for (size_t i = 0; i < sizeof shapes / sizeof *shapes; i++)
        for (int k = 0; k < 3; k++) run(shapes[i][0], shapes[i][1], shapes[i][2], shapes[i][3], L[k]);
    return 0;
}
