/* origin_test.c - zero is a state: total reduction and inversion, the origin on both rings, and no trap anywhere. */
#include "aether.h"
#include "ae4.h"
#include "total.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
static int fails;
#define CHECK(c, ...) do { int ok_ = (c); printf("  %s ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)
int main(void) {
    printf("zero as a state\n");
    int mod0 = 1, div0 = 1, inv = 1;
    for (uint64_t a = 0; a < 100000; a += 7) { if (t_mod(a, 0) != 0) mod0 = 0; if (t_div(a, 0) != T_INF) div0 = 0; }
    for (uint64_t c = 1; c < 1000; c++) if (t_mod(12345, c) != 12345 % c || t_div(12345, c) != 12345 / c) inv = 0;
    CHECK(mod0, "a mod 0 is the origin (0), for every a");
    CHECK(div0, "a / 0 is the infinity state");
    CHECK(inv, "every nonzero divisor still divides exactly as before");
    CHECK(t_inv_u(0) == T_INF && t_inv_u(T_INF) == 0 && t_inv_u(1) == 1, "inversion swaps 0 and infinity on words");
    CHECK(isinf(t_inv_d(0.0)) && t_inv_d(INFINITY) == 0.0 && t_inv_d(-INFINITY) == 0.0 && t_inv_d(4.0) == 0.25, "inversion swaps 0 and infinity on doubles, and -inf = 0 = inf (vantage 3)");

    ae_ring_t o = { 0, 0 };
    CHECK(ae_ring_index(&o) == AE_RING_ORIGIN, "the pair (0, 0) is the ring's origin, not 'off the ring'");
    ae_ring_advance(&o);
    CHECK(o.A == 0 && o.B == 0, "the origin is fixed by the ring step");
    CHECK(ae_ring_power(&o) == 0.0 && isinf(ae_ring_echo(&o)) && ae_ring_angle(&o) == 0.0, "origin: power 0, echo = inf, angle 0, no trap");
    ae_ring_t off = { 4, 6 }; CHECK(ae_ring_index(&off) == -1, "a pair that is neither on the ring nor the origin is still off it");
    ae_ring_t r; ae_ring_reset(&r); int good = 1; for (int k = 0; k <= 90; k++) { if (ae_ring_index(&r) != k) good = 0; ae_ring_advance(&r); }
    CHECK(good, "K = 0..90 still recovered from (A, B) alone");

    ae4_xi_t z; memset(&z, 0, sizeof z);
    CHECK(ae4_is_origin(&z) && ae4_cassini(&z) == 2 && !ae4_trinity(&z), "4096-bit origin: its own parity state (2), not on the +-1 orbit");
    ae4_xi_t f = z; ae4_fire(&f); CHECK(ae4_is_origin(&f), "FIRE leaves the 4096-bit origin fixed");
    ae4_water(&f); CHECK(ae4_is_origin(&f), "WATER leaves it fixed too");
    uint64_t th[AE4_L]; ae4_theta(&z, th); int zero = 1; for (int i = 0; i < AE4_L; i++) if (th[i]) zero = 0;
    CHECK(zero, "theta of the origin is 0");
    ae4_xi_t u; ae4_start(&u, 10); CHECK(!ae4_is_origin(&u) && ae4_cassini(&u) >= 0, "a point on the orbit is not the origin, and its parity is unchanged");
    u.a[3] ^= 1; CHECK(ae4_cassini(&u) == -1, "a point off the orbit still reads -1");
    printf(fails ? "FAILED\n" : "ALL PASS\n"); return fails != 0;
}
