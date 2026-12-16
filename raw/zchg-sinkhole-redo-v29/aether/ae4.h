/*
 * ae4.h - the strand state at 4096 bits (forum.zchg.org/t/768, Float4096 / base4096).
 *
 * Omega = (a, b) = a*phi + b in Z[phi], each coordinate 4096 bits = 341 base-4096
 * digits (12 bits a digit), wrapping mod 2^4096. FIRE and WATER are the same
 * addition and swap as in aether.h, now over 64 limbs; N_phi = b^2 + ab - a^2
 * is +-1 on the orbit exactly as before, mod 2^4096. The phase
 *     theta(Omega) = a * floor(2^4096 / phi) + b * 2 * floor(2^4096 / phi)  (mod 2^4096)
 * is 4096 bits, read as base-4096 digits from the top: digit p is the
 * reference of symbol p of a frame. The tower is the Lucas doubling
 * s -> s^2 - 2 modulo the Mersenne prime 2^4253 - 1 (the Lucas-Lehmer step:
 * from s = 4, M4253 is prime iff the tower reaches 0 after 4251 steps; the
 * check in the test runs it). Nothing here but limbs, adds, swaps and one
 * multiply: no table, no hash, no library.
 */
#ifndef AE4_H
#define AE4_H

#include <stddef.h>
#include <stdint.h>

#define AE4_L 64                       /* limbs of a and b: 4096 bits */
#define AE4_DIGITS 341                 /* base-4096 digits in 4096 bits (the last holds 4) */

typedef struct { uint64_t a[AE4_L], b[AE4_L]; } ae4_xi_t;

void ae4_start(ae4_xi_t *x, uint64_t n);            /* the orbit point (F_{n+1}, F_n) mod 2^4096, by fast doubling */
void ae4_fire(ae4_xi_t *x);
void ae4_water(ae4_xi_t *x);
int  ae4_trinity(const ae4_xi_t *x);                /* N_phi = +-1 (mod 2^4096) */
int  ae4_cassini(const ae4_xi_t *x);                /* the clock parity: 0 for +1, 1 for -1, 2 at the origin (0,0), -1 off the orbit */
int  ae4_is_origin(const ae4_xi_t *x);              /* X = 0: both a and b are zero; FIRE and WATER leave it fixed */
void ae4_theta(const ae4_xi_t *x, uint64_t th[AE4_L]);
void ae4_theta_add(uint64_t r[AE4_L], const uint64_t x[AE4_L], const uint64_t y[AE4_L]);
unsigned ae4_digit(const uint64_t th[AE4_L], int p);        /* base-4096 digit p from the top, 0..340 */
uint64_t ae4_top64(const uint64_t th[AE4_L]);
const uint64_t *ae4_phi(void);                      /* floor(2^4096 / phi), 64 limbs, derived on first use */

/* the Mersenne tower s -> s^2 - 2 mod 2^4253 - 1, 67 limbs */
#define AE4_TL 67
void ae4_tower(uint64_t s[AE4_TL]);
int  ae4_tower_zero(const uint64_t s[AE4_TL]);

/* the keyed mix on this state alone */
void ae4_mix(const void *key, size_t klen, const void *a, size_t alen, const void *b, size_t blen, uint8_t *out, size_t olen);

#endif
