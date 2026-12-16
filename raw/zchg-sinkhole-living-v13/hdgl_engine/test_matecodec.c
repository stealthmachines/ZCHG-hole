/* test_matecodec - hdgl_mate shapes: bit errors vs packet loss, wire per data byte */
#include "hdgl_mate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P 16
#define G 32
static uint64_t rs = 1;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static void run(int M, int S, int L, double loss) {
    hdgl_mate_t c;
    if (hdgl_mate_init(&c, M, S, L)) { printf("bad shape\n"); return; }
    enum { GROUPS = 128 };
    static int8_t x[G][MATE_MAXM];
    static unsigned sym[G][MATE_MAXS];
    long berr = 0, bits = 0, lost = 0;
    rs = 4242;
    for (int g = 0; g < GROUPS; g++) {
        for (int s = 0; s < G; s++) {
            for (int j = 0; j < S; j++) sym[s][j] = (unsigned)(rnd() % (unsigned)L);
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
                unsigned a = got[j] ^ (got[j] >> 1), b = sym[s][j] ^ (sym[s][j] >> 1);   /* Gray */
                berr += __builtin_popcount(a ^ b);
            }
            bits += S * c.bits;
        }
    }
    double wire = (double)GROUPS * (G * M + P * (16 + 28));
    printf("M=%3d S=%2d L=%2d (%3d bits/step)  loss %4.1f%% (%4ld/%d pk)  bit errors %7.4f%%  wire %5.2fx the data\n",
           M, S, L, S * c.bits, 100 * loss, lost, GROUPS * P, 100.0 * berr / bits, wire / (bits / 8.0));
}

int main(void) {
    const int shapes[][3] = { { 64, 24, 8 }, { 64, 24, 16 }, { 64, 24, 32 }, { 64, 20, 16 }, { 128, 48, 16 }, { 128, 40, 32 } };
    const double L[3] = { 0, 0.05, 0.2 };
    for (size_t i = 0; i < sizeof shapes / sizeof *shapes; i++)
        for (int k = 0; k < 3; k++) run(shapes[i][0], shapes[i][1], shapes[i][2], L[k]);
    return 0;
}
