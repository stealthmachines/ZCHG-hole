/* tools/substrate_check.c - the substrate's operators and the mix built on them. */
#include "hdgl_phimix.h"
#include "hdgl_substrate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int ok = 1;
    hdgl_sub_t u; hdgl_sub_reset(&u);
    printf("tower seed read off the ring: s = %llu (Lucas L2 = 3)\n", (unsigned long long)u.s); ok &= u.s == 3;
    hdgl_sub_t v = u; for (int i = 0; i < 100000; i++) hdgl_sub_scale(&v); for (int i = 0; i < 100000; i++) hdgl_sub_unscale(&v);
    int rt = v.a == u.a && v.b == u.b; printf("SCALE_PHI then STEP_S x100000 returns to the unit: %s\n", rt ? "PASS" : "FAIL"); ok &= rt;
    /* Cassini clock: F_{n}^2 - F_{n-1}F_{n+1} alternates -1,+1 : the norm of (a,b) = b^2 + ab - a^2 */
    int clock_ok = 1; hdgl_sub_t c = u;
    for (int i = 0; i < 60; i++) { hdgl_sub_scale(&c); long long a = (long long)c.a, b = (long long)c.b; long long nrm = b * b + a * b - a * a; if (nrm != ((c.steps & 1) ? -1 : 1) && nrm != ((c.steps & 1) ? 1 : -1)) clock_ok = 0; }
    printf("norm stays +-1 and its sign follows the step parity (60 steps): %s\n", clock_ok ? "PASS" : "FAIL"); ok &= clock_ok;
    /* avalanche: flip one bit of key or data, count output bits that change */
    srand(5); long total = 0; int n = 20000, minb = 256, maxb = 0;
    for (int t = 0; t < n; t++) {
        uint8_t key[24], d[40], o1[32], o2[32];
        for (int i = 0; i < 24; i++) key[i] = (uint8_t)rand();
        for (int i = 0; i < 40; i++) d[i] = (uint8_t)rand();
        hdgl_phimix(key, sizeof key, d, sizeof d, o1, 32);
        int bit = rand() % (64 * 8);
        if (bit < 24 * 8) key[bit / 8] ^= 1 << (bit % 8); else d[(bit - 192) / 8 % 40] ^= 1 << (bit % 8);
        hdgl_phimix(key, sizeof key, d, sizeof d, o2, 32);
        int diff = 0; for (int i = 0; i < 32; i++) diff += __builtin_popcount(o1[i] ^ o2[i]);
        total += diff; if (diff < minb) minb = diff; if (diff > maxb) maxb = diff;
    }
    double mean = (double)total / n;
    printf("one flipped input bit changes %.1f of 256 output bits on average (min %d, max %d)\n", mean, minb, maxb);
    ok &= mean > 120 && mean < 136 && minb > 60;
    /* same input, same output; different key, different output */
    uint8_t k1[16] = {1}, k2[16] = {2}, a[32], b[32], c2[32];
    hdgl_phimix(k1, 16, "abc", 3, a, 32); hdgl_phimix(k1, 16, "abc", 3, b, 32); hdgl_phimix(k2, 16, "abc", 3, c2, 32);
    int det = !memcmp(a, b, 32) && memcmp(a, c2, 32); printf("deterministic, and keyed: %s\n", det ? "PASS" : "FAIL"); ok &= det;
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
