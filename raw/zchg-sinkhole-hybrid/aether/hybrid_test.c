/* dna_test.c - the DNA over the counterless tunnel: what it costs on the wire, with the library gone. */
#include "dna.h"
#include "z8.h"
#include "aether.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }

static size_t run(const char *name, const uint8_t *data, size_t total, double loss, uint64_t *rng, int *exact) {
    dna_t S, R; dna_init(&S, 1); dna_init(&R, 0);
    z8_t tx, rx; z8_init(&tx, "dna-seed", 8); z8_init(&rx, "dna-seed", 8);
    static uint16_t sym[512], got[512]; static uint8_t bad[512], fr[2 + 4 * 300], out[70000];
    uint8_t *recv = malloc(total + 70000); size_t got_n = 0, at = 0, wire = 0; long frames = 0, lost = 0;
    dna_commit(&S); dna_commit(&R);
    while (at < total) {
        size_t used; int m = dna_encode(&S, data + at, total - at < 20000 ? total - at : 20000, sym, 256, &used);
        size_t fl = z8d_tx(&tx, sym, m, fr); frames++; wire += fl + 28;
        if ((double)(xs(rng) >> 11) / 9007199254740992.0 < loss) { lost++; dna_rollback(&S); continue; }   /* not taken: the genome is put back and the bytes encoded again */
        int64_t gap; int n = z8d_rx(&rx, fr, fl, got, bad, &gap);
        int taken = n >= m; for (int i = 0; i < n && taken; i++) if (bad[i]) taken = 0;
        long nb = taken ? dna_decode(&R, got, n, out) : -1;
        if (nb < 0 || (size_t)nb != used) { dna_rollback(&S); dna_rollback(&R); continue; }
        dna_commit(&S); dna_commit(&R);                                   /* the far end's ring has moved: the frame is taken */
        memcpy(recv + got_n, out, (size_t)nb); got_n += (size_t)nb; at += used;
    }
    *exact = got_n == total && !memcmp(recv, data, total);
    printf("  %-34s %8zu B in %5ld frames (%ld lost): wire %8zu B = %.3fx  [hit bytes %llu, literals %llu, runs %llu, refuted %llu]\n", name, total, frames, lost, wire, (double)wire / total,
           (unsigned long long)S.hits, (unsigned long long)S.literals, (unsigned long long)S.runs, (unsigned long long)S.refuted);
    free(recv); dna_free(&S); dna_free(&R);
    return wire;
}

int main(void) {
    uint64_t rng = 0xB5297A4D3F84D5A5ULL; int ex;
    size_t N = 400000; uint8_t *d = malloc(N);
    printf("the HYBRID: DNA over the counterless dense tunnel (z8.h), 5%% frame loss; no library, no counter, no tag, no ack word\n");
    for (size_t i = 0; i < N; i++) d[i] = (uint8_t)xs(&rng);
    size_t w_rand = run("new random bytes", d, N, 0.05, &rng, &ex); CHECK(ex, "new random bytes delivered exactly");
    size_t obj = 20000; uint8_t *o = malloc(obj); for (size_t i = 0; i < obj; i++) o[i] = (uint8_t)xs(&rng);
    for (size_t r = 0; r < 20; r++) memcpy(d + r * obj, o, obj);
    size_t w_rep = run("one 20 KB object, 20 times", d, 20 * obj, 0.05, &rng, &ex); CHECK(ex, "the repeated object delivered exactly");
    size_t base = 100000; uint8_t *b = malloc(base); for (size_t i = 0; i < base; i++) b[i] = (uint8_t)xs(&rng);
    for (size_t r = 0; r < 4; r++) { memcpy(d + r * base, b, base); for (size_t k = 0; k < base / 32 / 100; k++) d[r * base + (xs(&rng) % (base / 32)) * 32] ^= 0xFF; }
    size_t w_mut = run("100 KB, 4 passes, 1% chunks changed", d, 4 * base, 0.05, &rng, &ex); CHECK(ex, "the mutated stream delivered exactly");
    /* text-like: a small vocabulary of words, so the genome has structure to find */
    const char *words[] = { "dns", "query", "zchg", "hdgl", "lattice", "spiral", "tunnel", "ring", "strand", "octave", "phi", "echo" };
    size_t tl = 0; while (tl < 300000) { const char *w = words[xs(&rng) % 12]; size_t l = strlen(w); memcpy(d + tl, w, l); tl += l; d[tl++] = ' '; }
    size_t w_txt = run("word stream (12 words)", d, tl, 0.05, &rng, &ex); CHECK(ex, "the word stream delivered exactly");
    CHECK(w_rep < 20 * obj * 2 / 10, "a repeated object costs under 0.2 of its size (%.3fx)", (double)w_rep / (20 * obj));
    CHECK(w_txt < tl * 3 / 2, "a stream with structure costs %.2fx", (double)w_txt / tl);
    CHECK(w_rand < N * 3, "new data costs under 3x (%.2fx)", (double)w_rand / N);
    /* the dense check: one flipped sample is caught in its own group of 8 steps, and the lock still holds */
    { z8_t a, b; z8_init(&a, "chk", 3); z8_init(&b, "chk", 3);
      uint16_t s2[64], g2[64]; uint8_t bd[64], f2[2 + 4 * 40]; int64_t gp;
      for (int i = 0; i < 48; i++) s2[i] = (uint16_t)(xs(&rng) & 511);
      size_t fl2 = z8d_tx(&a, s2, 48, f2); f2[2 + 4 * 9 + 1] ^= 0x20;
      int n2 = z8d_rx(&b, f2, fl2, g2, bd, &gp); int badn = 0, first = -1; for (int i = 0; i < n2; i++) if (bd[i]) { badn++; if (first < 0) first = i; }
      CHECK(n2 >= 48 && badn > 0 && badn <= 16 && first >= 15, "one flipped sample marks only its own group of steps (%d symbols), the rest read clean", badn); }
    (void)w_mut;
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
