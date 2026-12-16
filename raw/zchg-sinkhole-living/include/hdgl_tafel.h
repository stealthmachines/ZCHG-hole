/*
 * hdgl_tafel.h - the Tafel core: GRAND_STATE Xi = <Omega, [a:b], s>
 *
 * Ported from the HDGL design posts (forum.zchg.org t/1051 #21 "Tafel
 * Phase 6", t/1063 #9 "Tafel Phase 7"):
 *
 *   Omega = (a,b) in Z[phi]           discrete vector core (a*phi + b)
 *   [a:b] in P^1(Q)                   projective wavefront (the ratio a/b)
 *   s in Z/pZ, p = 2^61 - 1           Lucas trace, ratcheted by AIR
 *
 *   FIRE  (transmit)       (a,b) -> (a+b, a)        multiply by phi
 *   WATER (rewind)         (a,b) -> (b, a-b)        divide by phi (FIRE^-1)
 *   AIR   (epoch ratchet)  (a,b) -> (2a-b, b-a),    s -> s^2 - 2 mod p
 *   AIR^-1 (P7)            (a,b) -> (a+b, a+2b),    s -> (s+2)^((p+1)/4) mod p
 *   EARTH (seal)           N_phi(a,b) = -a^2 + ab + b^2 in {-1,+1}
 *
 * Dual vantage (P7): VANTAGE_phi X^2-X-1=0 with N_phi, VANTAGE_E X^2-X+1=0
 * with N_E(a,b) = a^2 + ab + b^2. The psi atom map (P7) projects Omega to a
 * Q0.64 carrier phase theta = a*PHI_Q64 + b*UNIT_Q64 (mod 2^64) and from
 * there to one of the 85 analog atoms of hdgl_atoms.h.
 *
 * Header-only, GCC/Clang (__uint128_t).
 */
#ifndef HDGL_TAFEL_H
#define HDGL_TAFEL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define HDGL_MERSENNE_61     ((1ULL << 61) - 1)
#define HDGL_P61_SQRT_EXP    (1ULL << 59)            /* (p+1)/4 */
#define HDGL_ATOM_COUNT      85
#define HDGL_PHI_Q64         0x9E3779B97F4A7C15ULL   /* floor(2^64 / phi) */
#define HDGL_UNIT_Q64        0x3C6EF372FE94F82AULL   /* 2*PHI_Q64 mod 2^64 */

typedef struct {
    int64_t  a;
    int64_t  b;
    uint64_t s;
} hdgl_xi_t;

/* ---- EARTH: the invariant ----------------------------------------------- */
static inline int64_t hdgl_earth_norm(const hdgl_xi_t *xi) {
    return -(xi->a * xi->a) + (xi->a * xi->b) + (xi->b * xi->b);
}
static inline int64_t hdgl_vantage_e_norm(const hdgl_xi_t *xi) {
    return (xi->a * xi->a) + (xi->a * xi->b) + (xi->b * xi->b);
}
/* Trinity: odd -1, even +1 are live states; 0 is the (invalid) centre. */
static inline bool hdgl_trinity_valid(const hdgl_xi_t *xi) {
    int64_t n = hdgl_earth_norm(xi);
    return n == 1 || n == -1;
}
static inline bool hdgl_oracle_collapse(const hdgl_xi_t *xi, int64_t expected_e_norm) {
    if (!hdgl_trinity_valid(xi)) return false;
    return hdgl_vantage_e_norm(xi) == expected_e_norm;
}

/* ---- psi atom map (P7): Omega -> carrier phase -> atom ------------------- */
static inline uint64_t hdgl_omega_to_theta(const hdgl_xi_t *xi) {
    return (uint64_t)xi->a * HDGL_PHI_Q64 + (uint64_t)xi->b * HDGL_UNIT_Q64;
}
static inline uint8_t hdgl_psi_atom_index(const hdgl_xi_t *xi) {
    return (uint8_t)(((__uint128_t)hdgl_omega_to_theta(xi) * HDGL_ATOM_COUNT) >> 64);
}
/* theta as a real phase in [0, 2*pi) */
static inline double hdgl_theta_radians(uint64_t theta) {
    return (double)theta * (6.283185307179586476925286766559 / 18446744073709551616.0);
}

/* ---- FIRE / WATER -------------------------------------------------------- */
static inline uint8_t hdgl_fire_step(hdgl_xi_t *xi) {            /* P7: returns psi atom */
    int64_t na = xi->a + xi->b, nb = xi->a;
    xi->a = na; xi->b = nb;
    return hdgl_psi_atom_index(xi);
}
static inline void hdgl_water_unstep(hdgl_xi_t *xi) {
    int64_t pa = xi->b, pb = xi->a - xi->b;
    xi->a = pa; xi->b = pb;
}

/* ---- AIR ratchet (P6) and its inverse (P7) -------------------------------- */
static inline uint64_t hdgl_mod_mul61(uint64_t x, uint64_t y) {
    return (uint64_t)(((__uint128_t)x * y) % HDGL_MERSENNE_61);
}
static inline uint64_t hdgl_mod_pow61(uint64_t base, uint64_t exp) {
    uint64_t r = 1;
    base %= HDGL_MERSENNE_61;
    while (exp) {
        if (exp & 1) r = hdgl_mod_mul61(r, base);
        base = hdgl_mod_mul61(base, base);
        exp >>= 1;
    }
    return r;
}
static inline void hdgl_air_jump(hdgl_xi_t *xi) {
    int64_t na = 2 * xi->a - xi->b, nb = xi->b - xi->a;
    xi->a = na; xi->b = nb;
    uint64_t sq = hdgl_mod_mul61(xi->s, xi->s);
    xi->s = sq >= 2 ? sq - 2 : HDGL_MERSENNE_61 + sq - 2;
}
static inline void hdgl_air_unstep(hdgl_xi_t *xi) {
    int64_t pa = xi->a + xi->b, pb = xi->a + 2 * xi->b;
    xi->a = pa; xi->b = pb;
    xi->s = hdgl_mod_pow61((xi->s + 2) % HDGL_MERSENNE_61, HDGL_P61_SQRT_EXP);
}

/* Seed Xi_0 from the cluster secret: HKDF-SHA256(LN_CLUSTER_SECRET,
 * "HDGL-TAFEL-P6"). Omega is placed on the unit-norm orbit (a,b) =
 * (F_{k+1}, F_k) with k from the OKM, so EARTH holds from the first frame;
 * s is the OKM's trace word reduced mod p. Implemented in hdgl_living.c. */
void hdgl_tafel_seed(hdgl_xi_t *xi, const void *secret, size_t secret_len);

/* Keep Omega inside int64 forever: FIRE grows it by phi per step, so once
 * |a| passes 2^60 fold it back by WATER steps to the same Fibonacci orbit
 * position modulo 64 steps (the orbit, the norm and the atom sequence are
 * unaffected in distribution; the fold count is kept by the caller). */
static inline int hdgl_tafel_fold(hdgl_xi_t *xi) {
    int folds = 0;
    while ((xi->a > (1LL << 60) || xi->a < -(1LL << 60)) && folds < 64) { hdgl_water_unstep(xi); folds++; }
    return folds;
}

#endif /* HDGL_TAFEL_H */
