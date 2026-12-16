/*
 * test_wave - atoms as packets that combine into one analog waveform:
 * how many bits a symbol holds, what it costs on the wire, and what packet
 * loss does when nothing is sent again.
 */
#include "hdgl_wave.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P 8                /* packets a group */
#define G 64               /* symbols a group */
#define HDR 4              /* group number in each packet */

static uint64_t rs = 12345;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static void run(int M, double loss) {
    static hdgl_wave_t w;
    hdgl_wave_init(&w, "test cluster secret", 19, 99, M, 0.995);
    enum { NSYM = 64 * 400 };
    static unsigned v[NSYM];
    static int8_t x[G][HDGL_WAVE_MAXM];
    long bit_err = 0, sym_err = 0, lost_pk = 0, pk = 0;
    rs = 777;
    for (int i = 0; i < NSYM; i++) v[i] = (unsigned)(rnd() % (unsigned)w.S);
    for (int g = 0; g < NSYM / G; g++) {
        for (int j = 0; j < G; j++) hdgl_wave_encode(&w, (uint64_t)(g * G + j), v[g * G + j], x[j]);
        bool arrived[P];
        for (int p = 0; p < P; p++) { arrived[p] = (double)(rnd() % 100000) / 100000.0 >= loss; pk++; lost_pk += !arrived[p]; }
        for (int j = 0; j < G; j++) {
            bool have[HDGL_WAVE_MAXM];
            int8_t y[HDGL_WAVE_MAXM];
            for (int m = 0; m < M; m++) { have[m] = arrived[m % P]; y[m] = have[m] ? x[j][m] : 0; }
            unsigned got = hdgl_wave_decode(&w, (uint64_t)(g * G + j), y, have);
            unsigned want = v[g * G + j];
            sym_err += got != want;
            bit_err += __builtin_popcount(got ^ want);
        }
    }
    double data_bytes = (double)NSYM * w.bits / 8.0;
    double wire = (double)(NSYM / G) * (G * M + P * (HDR + 28));          /* samples + headers + IP/UDP */
    printf("M=%3d  %2d distinguishable atoms -> %d bits/symbol  loss %4.1f%% (%ld of %ld packets)  "
           "symbol errors %6.3f%%  bit errors %6.3f%%  wire %.1fx the data\n",
           M, w.distinct, w.bits, 100 * loss, lost_pk, pk, 100.0 * sym_err / NSYM,
           100.0 * bit_err / ((double)NSYM * w.bits), wire / data_bytes);
}

int main(void) {
    const int Ms[3] = { 16, 32, 64 };
    const double losses[4] = { 0, 0.05, 0.20, 0.50 };
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 4; j++) run(Ms[i], losses[j]);
    return 0;
}
