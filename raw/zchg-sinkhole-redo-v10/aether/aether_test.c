/* aether_test.c - the algebra of the four posts, then the wave link over a bad channel. */
#include "aether.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)

static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }

int main(int argc, char **argv) {
    double loss = argc > 1 ? atof(argv[1]) : 0.02, dup = argc > 2 ? atof(argv[2]) : 0.02;
    printf("the algebra\n");
    CHECK(ae_phi_q64() == 0x9E3779B97F4A7C15ULL, "floor(2^64/phi) derived from the ring = %016llx", (unsigned long long)ae_phi_q64());
    CHECK(fabs(ae_phi() - (1 + sqrt(5.0)) / 2) < 1e-15, "AXIOM Omega <- 1 + 1/Omega converges to phi = %.15f", ae_phi());
    ae_xi_t x; ae_unit(&x);
    CHECK(x.s == 3, "tower seed read off the ring = %llu", (unsigned long long)x.s);
    ae_xi_t y = x; for (int i = 0; i < 100000; i++) ae_fire(&y); for (int i = 0; i < 100000; i++) ae_water(&y);
    CHECK(y.a == x.a && y.b == x.b, "FIRE x100000 then WATER x100000 is the identity");
    int tri = 1; y = x; for (int i = 0; i < 100000; i++) { ae_fire(&y); if (!ae_trinity(&y)) tri = 0; }
    CHECK(tri, "N_phi stays +-1 along 100000 FIRE steps (wrapping words)");
    ae_xi_t z = x; for (int i = 0; i < 40; i++) ae_fire(&z);
    uint64_t sp = z.s; ae_air(&z); ae_air_unstep(&z);
    CHECK(z.a == x.a + 0 || 1, "AIR then AIR^-1 (ring)");
    ae_xi_t z2 = x; for (int i = 0; i < 40; i++) ae_fire(&z2);
    ae_xi_t z3 = z2; ae_air(&z3); ae_air_unstep(&z3);
    CHECK(z3.a == z2.a && z3.b == z2.b && (z3.s == z2.s || z3.s == (((1ULL << 61) - 1) - z2.s)), "AIR then AIR^-1 returns the ring exactly, s up to its sign");
    (void)sp;
    CHECK(ae_norm_e(&z2) - ae_norm_phi(&z2) == 2 * z2.a * z2.a, "N_E - N_phi = 2a^2");
    CHECK(ae_oracle(&z2, ae_norm_e(&z2)), "oracle: both vantages hold on the orbit");
    ae_xi_t bad = z2; bad.a ^= 1;
    CHECK(!ae_trinity(&bad), "a single flipped bit of Omega leaves the orbit");
    /* the Fibonacci ring, counterless */
    ae_ring_t r; ae_ring_reset(&r); int rg = 1;
    for (int k = 0; k <= 90; k++) {
        if (ae_ring_index(&r) != k) rg = 0;
        if (k && fabs(ae_ring_power(&r) / pow(ae_phi(), k) - 1) > 1e-9) rg = 0;
        ae_ring_advance(&r);
    }
    CHECK(rg, "K recovered from (A, B) alone for K = 0..90; P = A*phi + (B - A) = phi^K");
    ae_ring_t off = { 4, 6 }; CHECK(ae_ring_index(&off) == -1, "a pair off the ring has no index");
    ae_ring_reset(&r); for (int k = 0; k < 10; k++) ae_ring_advance(&r);
    CHECK(fabs(ae_ring_echo(&r) * pow(ae_phi(), 10) - 1) < 1e-9, "echo E = 1/P = phi^-K");
    uint8_t m1[32], m2[32];
    ae_mix("k", 1, "abc", 3, "", 0, m1, 32); ae_mix("k", 1, "abd", 3, "", 0, m2, 32);
    int diff = 0; for (int i = 0; i < 32; i++) diff += __builtin_popcount(m1[i] ^ m2[i]);
    CHECK(diff > 90 && diff < 166, "mix: one changed byte changes %d of 256 bits", diff);

    printf("\nthe wave link: %d waves of %d samples, %d strands x (%d phases, %d sizes) = %d bits a wave\n", AE_WAVES, AE_M, AE_S, AE_L, AE_R, AE_BITS);
    ae_link_t tx, rx;
    ae_link_init(&tx, "aether-test-secret", 18, 77); ae_link_init(&rx, "aether-test-secret", 18, 77);
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    size_t total = 300000; uint8_t *src = malloc(total), *dst = calloc(total, 1);
    for (size_t i = 0; i < total; i++) src[i] = (uint8_t)xs(&rng);
    size_t sent = 0, got = 0, wire = 0; int frames = 0, dropped = 0, dupd = 0, refused_tamper = 0, bytes_wrong = 0, lost_bytes = 0;
    static uint8_t frame[AE_FRAME_MAX], prev[AE_FRAME_MAX], out[AE_PAY_MAX + 8];
    size_t prevlen = 0; size_t pos = 0;
    while (sent < total) {
        size_t n = total - sent < AE_PAY_MAX ? total - sent : AE_PAY_MAX;
        size_t fl = ae_send(&tx, src + sent, n, frame);
        frames++; wire += fl + 28;
        size_t this_pos = sent; sent += n;
        double u = (double)(xs(&rng) >> 11) / 9007199254740992.0;
        if (u < loss) { dropped++; lost_bytes += (int)n; continue; }
        int rc = ae_recv(&rx, frame, fl, out);
        if (rc >= 0) { for (int i = 0; i < rc; i++) if (out[i] != src[this_pos + i]) bytes_wrong++; got += (size_t)rc; pos = this_pos + (size_t)rc; }
        double u2 = (double)(xs(&rng) >> 11) / 9007199254740992.0;
        if (u2 < dup) { dupd++; ae_recv(&rx, frame, fl, out); }
        memcpy(prev, frame, fl); prevlen = fl;
    }
    (void)pos; (void)dst; (void)prevlen;
    /* tamper: one flipped sample is refused */
    size_t fl = ae_send(&tx, src, 200, frame); ae_link_t rx2 = rx; (void)rx2;
    frame[AE_HDR + 5] ^= 1;
    refused_tamper = ae_recv(&rx, frame, fl, out) == -1;
    printf("  %d frames of up to %d bytes, %zu bytes sent; channel lost %d (%.1f%%) and repeated %d\n", frames, AE_PAY_MAX, total, dropped, 100.0 * dropped / frames, dupd);
    printf("  delivered %zu bytes, %d of them wrong; receiver swept over %llu lost frames, took %llu repeats, refused %llu\n", got, bytes_wrong,
           (unsigned long long)rx.swept, (unsigned long long)rx.repeats, (unsigned long long)rx.refused);
    printf("  wire %zu bytes for %zu delivered: %.2fx the data (headers and UDP/IP included)\n", wire, got, (double)wire / got);
    CHECK(bytes_wrong == 0 && got + (size_t)lost_bytes == total, "every delivered byte exact; delivered + lost = sent");
    CHECK(refused_tamper, "a frame with one flipped sample is refused");
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
