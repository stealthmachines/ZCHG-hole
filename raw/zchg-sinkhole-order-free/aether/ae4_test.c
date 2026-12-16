#include "ae4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
int main(void) {
    printf("the 4096-bit strand\n");
    const uint64_t *P = ae4_phi();
    CHECK(P[63] == 0x9E3779B97F4A7C15ULL, "floor(2^4096/phi), top limb %016llx, matches the 64-bit value", (unsigned long long)P[63]);
    ae4_xi_t x; ae4_start(&x, 0);
    CHECK(x.a[0] == 1 && x.b[0] == 0, "start(0) is the unit (F_1, F_0)");
    ae4_xi_t y; ae4_start(&y, 10); CHECK(y.a[0] == 89 && y.b[0] == 55, "start(10) = (F_11, F_10) = (89, 55)");
    ae4_xi_t z; ae4_start(&z, 0x123456789ABCDEF1ULL);
    CHECK(ae4_trinity(&z), "N_phi = +-1 exactly (mod 2^4096) at a full-width point reached by fast doubling");
    ae4_xi_t w = z; for (int i = 0; i < 20000; i++) ae4_fire(&w); for (int i = 0; i < 20000; i++) ae4_water(&w);
    CHECK(!memcmp(&w, &z, sizeof w), "FIRE x20000 then WATER x20000 is the identity at 4096 bits");
    ae4_xi_t v = z; for (int i = 0; i < 100; i++) ae4_fire(&v);
    ae4_xi_t s; ae4_start(&s, 0x123456789ABCDEF1ULL + node A);
    CHECK(!memcmp(&v, &s, sizeof v) && ae4_trinity(&v), "100 FIRE steps equal start(n+node A), still on the orbit");
    uint64_t th[64], th2[64]; ae4_theta(&z, th); ae4_theta(&v, th2);
    int same = 0; for (int p = 0; p < 256; p++) same += ae4_digit(th, p) == ae4_digit(th2, p);
    int hist[16] = {0}; for (int p = 0; p < 256; p++) hist[ae4_digit(th, p) >> 8]++;
    int mx = 0; for (int i = 0; i < 16; i++) if (hist[i] > mx) mx = hist[i];
    CHECK(same < 8 && mx < 40, "theta's base-4096 digits: %d of 256 agree between two orbit points (chance 0.06), fullest of 16 bins holds %d of 256 (flat 16)", same, mx);
    uint64_t t[67]; memset(t, 0, sizeof t); t[0] = 4;
    for (int i = 0; i < 4251; i++) ae4_tower(t);
    CHECK(ae4_tower_zero(t), "Lucas-Lehmer: s -> s^2 - 2 from 4 reaches 0 after 4251 steps, so 2^4253 - 1 is prime and the tower is a field step");
    uint8_t o1[32], o2[32]; long tot = 0, n = 300, mn = 256, mxd = 0;
    srand(7);
    for (int i = 0; i < n; i++) {
        uint8_t k[24], d[300]; for (int j = 0; j < 24; j++) k[j] = (uint8_t)rand(); for (int j = 0; j < 300; j++) d[j] = (uint8_t)rand();
        ae4_mix(k, 24, d, 300, "", 0, o1, 32);
        int bit = rand() % (324 * 8); if (bit < 192) k[bit / 8] ^= 1 << (bit % 8); else d[(bit - 192) / 8] ^= 1 << (bit % 8);
        ae4_mix(k, 24, d, 300, "", 0, o2, 32);
        int df = 0; for (int j = 0; j < 32; j++) df += __builtin_popcount(o1[j] ^ o2[j]); tot += df; if (df < mn) mn = df; if (df > mxd) mxd = df;
    }
    CHECK(tot / (double)n > 120 && tot / (double)n < 136 && mn > 80, "mix: one flipped input bit changes %.1f of 256 output bits on average (min %ld, max %ld)", tot / (double)n, mn, mxd);
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
