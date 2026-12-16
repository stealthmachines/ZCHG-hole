/* z8_test.c - the counterless tunnel: its ring, its lock, its heal, its manifold, and the wire. */
#include "z8.h"
#include "aether.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
int main(int argc, char **argv) {
    double loss = argc > 1 ? atof(argv[1]) : 0.05; int m = argc > 2 ? atoi(argv[2]) : 64;
    printf("the manifold M (barycentric subdivision of the K+1 simplex, K = 0..7)\n");
    int mok = 1; for (int K = 0; K < 8; K++) if (!z8_manifold_ok(K)) mok = 0;
    CHECK(mok, "vertices grow, dimension stays, Euler characteristic stays 1, for every octave");
    printf("\nthe tunnel: no counter, no sequence, no length, no hint, no tag, no ack, no library\n");
    z8_t tx, rx; z8_init(&tx, "z8-seed", 7); z8_init(&rx, "z8-seed", 7);
    z8_t wrong; z8_init(&wrong, "other-seed", 10);
    uint64_t rng = 0xA24BAED4963EE407ULL;
    long steps_total = 300000 / 9 * 8, sent = 0, delivered = 0, wrongsym = 0, dropped_steps = 0, gap_reported = 0, gap_exact = 0, nframes = 0, lostf = 0;
    size_t wire = 0; static uint16_t sym[256], got[256], src[1 << 16]; static uint8_t bad[256], fr[2 + 4 * 256];
    long idx = 0;
    while (sent < steps_total) {
        for (int i = 0; i < m; i++) { sym[i] = (uint16_t)(xs(&rng) & 511); src[(idx + i) & 0xFFFF] = sym[i]; }
        size_t fl = z8_tx(&tx, sym, m, fr); nframes++; wire += fl + 28; sent += m;
        if ((double)(xs(&rng) >> 11) / 9007199254740992.0 < loss) { lostf++; dropped_steps += m; idx += m; continue; }
        int64_t gap = 0; int n = z8_rx(&rx, fr, fl, got, bad, &gap);
        if (n < 0) { printf("  refused a frame\n"); continue; }
        if (gap == (int64_t)(dropped_steps - gap_reported)) gap_exact++;
        gap_reported = dropped_steps;
        for (int i = 0; i < n; i++) { if (bad[i] || got[i] != src[(idx + i) & 0xFFFF]) wrongsym++; delivered++; }
        idx += m;
    }
    printf("  %ld frames of %d steps, the channel lost %ld; the receiver healed %llu times and measured %llu lost steps (the wire lost %ld)\n",
           nframes, m, lostf, (unsigned long long)rx.healed, (unsigned long long)rx.lost_steps, dropped_steps);
    printf("  delivered %ld symbols, %ld wrong; wire %zu bytes for %ld delivered symbols (%.2f bytes per 9 bits)\n", delivered, wrongsym, wire, delivered, (double)wire / delivered);
    CHECK(wrongsym == 0, "every delivered symbol exact");
    CHECK(rx.lost_steps == (uint64_t)dropped_steps, "the ring lock measures the steps the wire lost, exactly");
    /* a wrong seed cannot lock */
    for (int i = 0; i < m; i++) sym[i] = (uint16_t)(xs(&rng) & 511);
    size_t fl = z8_tx(&tx, sym, m, fr); int64_t gap; int n = z8_rx(&wrong, fr, fl, got, bad, &gap);
    CHECK(n < 0, "a receiver with another seed cannot lock the ring");
    /* a flipped sample is seen by the two strands disagreeing */
    for (int i = 0; i < m; i++) sym[i] = (uint16_t)(xs(&rng) & 511);
    fl = z8_tx(&tx, sym, m, fr); fr[2 + 4 * 3 + 1] ^= 0x10;
    n = z8_rx(&rx, fr, fl, got, bad, &gap);
    CHECK(n == m && bad[3] && (bad[0] + bad[1] + bad[2] + bad[4]) == 0, "one flipped sample: the two strands disagree at that step only (no CRC)");
    /* a frame longer than the buffers is refused on both sides, never written past them */
    { z8_t a2, b2; z8_init(&a2, "big", 3); z8_init(&b2, "big", 3);
      static uint16_t bigsym[2000], bigout[2000]; static uint8_t bigfr[2 + 4 * 600], bigbad[2000]; int64_t gp;
      CHECK(z8d_tx(&a2, bigsym, 481, bigfr) == 0, "a dense frame of more than 480 symbols is refused by the sender");
      CHECK(z8d_tx(&a2, bigsym, 480, bigfr) == 2 + 4 * 256, "480 symbols fit exactly 256 steps");
      CHECK(z8d_rx(&b2, bigfr, 2 + 4 * 600, bigout, bigbad, &gp) == -1, "a datagram of 600 steps is refused by the receiver"); }
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
