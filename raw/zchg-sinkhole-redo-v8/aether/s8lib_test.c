/* s8lib_test.c - the spiral-addressed library: bytes on the wire for traffic that repeats and for traffic that does not. */
#include "s8lib.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }

/* send `data` through a lossy link; returns wire bytes (UDP/IP counted), fills `bad` with wrong bytes delivered */
static size_t run(const char *name, const uint8_t *data, size_t total, double loss, uint64_t *rng, int quiet) {
    s8lib_t A, B; s8lib_init(&A); s8lib_init(&B);
    ae_link_t tx, rx; ae_link_init(&tx, "lib-secret", 10, 9); ae_link_init(&rx, "lib-secret", 10, 9);
    static uint8_t fr[S8_FRAME_MAX], out[2048];
    size_t at = 0, wire = 0, got = 0; int frames = 0, lost = 0, nacks = 0, bad = 0;
    uint8_t *recvd = malloc(total + 4096);
    while (at < total) {
        size_t used; uint64_t seq = tx.frames;
        size_t fl = s8lib_send(&A, &tx, data + at, total - at, &used, fr);
        frames++; wire += fl + 28;
        if ((double)(xs(rng) >> 11) / 9007199254740992.0 < loss) { lost++; /* the frame never arrived: take its bytes back */
            /* the receiver did not move; the sender re-sends the same data on the next orbit step (selective repeat) */
            ae_link_t tmp = rx; (void)tmp;
            /* a lost frame leaves the orbit one step ahead at the sender; the receiver sweeps over it */
            continue; }
        int rc = s8lib_recv(&B, &rx, fr, fl, out);
        if (rc == -3) { nacks++; s8lib_forget(&A); continue; }
        if (rc < 0) { bad++; continue; }
        s8lib_ack(&A, seq);
        if (memcmp(out, data + at, (size_t)rc)) bad++;
        memcpy(recvd + got, out, (size_t)rc); got += (size_t)rc; at += used;
    }
    if (!quiet) printf("  %-34s %8zu B in %5d frames (%d lost, %d refs-missing): wire %8zu B = %.3fx, %d bad\n", name, total, frames, lost, nacks, wire, (double)wire / total, bad);
    int exact = got == total && !memcmp(recvd, data, total) && !bad;
    CHECK(exact, "%s delivered exactly", name);
    free(recvd);
    return wire;
}

int main(void) {
    uint64_t rng = 0xB5297A4D3F84D5A5ULL;
    size_t N = 400000; uint8_t *d = malloc(N);
    printf("through the spiral wire (spiral8.h), 5%% frame loss, 9 bits a strand point\n");
    for (size_t i = 0; i < N; i++) d[i] = (uint8_t)xs(&rng);
    size_t w_rand = run("new random bytes", d, N, 0.05, &rng, 0);
    /* a 20 KB object fetched 20 times (the earlier browsing: libraries held 99.96% on a repeat) */
    size_t obj = 20000; uint8_t *o = malloc(obj); for (size_t i = 0; i < obj; i++) o[i] = (uint8_t)xs(&rng);
    for (size_t r = 0; r < 20; r++) memcpy(d + r * obj, o, obj);
    size_t w_rep = run("one 20 KB object, 20 times", d, 20 * obj, 0.05, &rng, 0);
    /* a name list with a few changes: the same 100 KB, each pass with 1% of its chunks changed */
    size_t base = 100000; uint8_t *b = malloc(base); for (size_t i = 0; i < base; i++) b[i] = (uint8_t)xs(&rng);
    for (size_t r = 0; r < 4; r++) { memcpy(d + r * base, b, base); for (size_t k = 0; k < base / 32 / 100; k++) d[r * base + (xs(&rng) % (base / 32)) * 32] ^= 0xFF; }
    size_t w_mut = run("100 KB, 4 passes, 1% of chunks changed", d, 4 * base, 0.05, &rng, 0);
    CHECK(w_rep < (20 * obj) * 3 / 10, "a repeated object costs under 0.3 of its size on the wire (%.3fx)", (double)w_rep / (20 * obj));
    CHECK(w_mut < (4 * base) * 12 / 10, "a mostly-unchanged stream costs %.3fx", (double)w_mut / (4 * base));
    CHECK(w_rand > N, "new data still costs more than itself, as it must (%.2fx)", (double)w_rand / N);
    free(d); free(o); free(b);
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
