/* dna_persist_test.c - the genome keeps learning across sessions, stays bounded, and gets faster with use. */
#define _POSIX_C_SOURCE 200809L
#include "dna.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static size_t corpus(uint8_t *d, size_t size, uint64_t seed) {              /* json-log lines: the same grammar, different records */
    uint64_t r = seed; size_t t = 0; char line[200];
    while (t < size) {
        int n = snprintf(line, sizeof line, "{\"client\": \"192.168.0.%llu\", \"qname\": \"host%llu.example.com\", \"qtype\": \"A\", \"status\": \"%s\", \"ms\": %llu}\n",
                         (unsigned long long)(1 + xs(&r) % 254), (unsigned long long)(xs(&r) % 5000), (xs(&r) % 4) ? "OK" : "BLOCKED", (unsigned long long)(xs(&r) % 80));
        for (int i = 0; i < n && t < size; i++) d[t++] = (uint8_t)line[i];
    }
    return t;
}
/* encode a whole buffer as the pipe does: chunks, a commit after each; returns the symbols used (the wire cost in 9-bit symbols) */
static size_t push(dna_t *g, const uint8_t *d, size_t n, uint16_t *symout, size_t *symn, int rollback_every) {
    static uint16_t sym[1500]; size_t at = 0, total = 0; int chunk = 0;
    while (at < n) {
        size_t used; int m = dna_encode(g, d + at, n - at < 20000 ? n - at : 20000, sym, 640, &used);
        if (rollback_every && ++chunk % rollback_every == 0) { dna_rollback(g); continue; }   /* a frame the far end did not take */
        dna_commit(g); if (symout) memcpy(symout + total, sym, (size_t)m * 2); total += (size_t)m; at += used;
    }
    if (symn) *symn = total;
    return total;
}
int main(void) {
    enum { N = 60000 }; static uint8_t A[N + 200], B[N + 200]; corpus(A, N, 11); corpus(B, N, 99);
    static uint16_t s1[N + 2000], s2[N + 2000]; size_t n1, n2;
    printf("genome persistence tests\n");
    /* 1. the memo changes nothing a receiver can see: same symbols, same fingerprint, rollbacks included */
    dna_t a, b; dna_init(&a, 1); dna_init(&b, 1); b.nomemo = 1;
    push(&a, A, N, s1, &n1, 4); push(&b, A, N, s2, &n2, 4);
    CHECK(n1 == n2 && !memcmp(s1, s2, n1 * 2) && dna_fingerprint(&a) == dna_fingerprint(&b), "memoised and plain walks give identical symbols (%zu) and the same fingerprint, with rollbacks", n1);
    /* the decoder, with its own memo, gets the bytes back */
    dna_t r; dna_init(&r, 0); static uint8_t back[N + 200]; long ob = dna_decode(&r, s1, (int)n1, back);
    CHECK(ob == N && !memcmp(back, A, N) && dna_fingerprint(&r) == dna_fingerprint(&a), "a decoder (memo on) returns the bytes and lands on the same fingerprint");
    /* 2. save and load: the same genome, the same next symbols */
    const char *path = "dna_persist_test.genome"; remove(path);
    CHECK(dna_save(&a, path) == 0, "genome saved"); FILE *f = fopen(path, "rb"); long sz = 0; if (f) { fseek(f, 0, SEEK_END); sz = ftell(f); fclose(f); }
    dna_t l; dna_init(&l, 1); int lr = dna_load(&l, path);
    CHECK(lr == 0 && dna_fingerprint(&l) == dna_fingerprint(&a), "loaded genome has the saved fingerprint (file %ld B for %llu bytes seen)", sz, (unsigned long long)(a.hits + a.literals));
    dna_reset_history(&a); static uint16_t t1[N + 2000], t2[N + 2000]; size_t m1, m2;
    push(&a, B, N, t1, &m1, 0); push(&l, B, N, t2, &m2, 0);
    CHECK(m1 == m2 && !memcmp(t1, t2, m1 * 2) && dna_fingerprint(&a) == dna_fingerprint(&l), "after a restart the loaded genome encodes new traffic exactly as the one that never stopped");
    CHECK(sz > 0 && sz <= (long)(((size_t)1 << DNA_BITS) * 16 + 64), "the file is bounded by the table: %ld B of at most %zu B", sz, ((size_t)1 << DNA_BITS) * 16 + 64);
    /* 3. it improves: traffic of the same kind, different records, costs less after A than from nothing */
    dna_t e; dna_init(&e, 1); static uint16_t u[N + 2000]; size_t mc; push(&e, B, N, u, &mc, 0);
    CHECK(m2 < mc, "same grammar, new records: %zu symbols after learning, %zu from an empty genome (%.0f%% of the cost)", m2, mc, 100.0 * (double)m2 / (double)mc);
    /* 4. it gets faster: walking what the genome already knows costs lookups, not folds */
    dna_t w; dna_init(&w, 1); dna_reset_history(&w); size_t k; double t0 = now(); push(&w, A, N, NULL, &k, 0); double first = now() - t0;
    dna_reset_history(&w); t0 = now(); push(&w, A, N, NULL, &k, 0); double second = now() - t0;
    dna_t w2; dna_init(&w2, 1); w2.nomemo = 1; push(&w2, A, N, NULL, &k, 0); dna_reset_history(&w2); t0 = now(); push(&w2, A, N, NULL, &k, 0); double plain2 = now() - t0;
    CHECK(second < first, "the second pass over known traffic: %.3f s, the first %.3f s (%.1fx faster); without the memo the second pass takes %.3f s", second, first, first / second, plain2);
    /* 5. a damaged file is refused and leaves the genome empty, so the two ends fall back to empty together */
    f = fopen(path, "r+b"); fseek(f, sz / 2, SEEK_SET); int cbyte = fgetc(f); fseek(f, sz / 2, SEEK_SET); fputc(cbyte ^ 0x55, f); fclose(f);
    dna_t z; dna_init(&z, 1); dna_encode(&z, A, node A, s1, 64, &(size_t){0});
    CHECK(dna_load(&z, path) == -1 && dna_fingerprint(&z) == 0, "a damaged genome file is refused and leaves the genome empty");
    CHECK(dna_load(&z, "no-such-file.genome") == 1, "no file means start empty");
    remove(path);
    dna_free(&a); dna_free(&b); dna_free(&r); dna_free(&l); dna_free(&e); dna_free(&w); dna_free(&w2); dna_free(&z);
    printf(ok ? "ALL PASS\n" : "SOME FAILED\n"); return ok ? 0 : 1;
}
