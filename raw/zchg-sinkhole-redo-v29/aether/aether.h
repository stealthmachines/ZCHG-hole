/*
 * aether.h - the new paradigm, from four posts only:
 *   forum.zchg.org/t/1063/9   Tafel Phase 7 (bidirectional dual-vantage closure)
 *   forum.zchg.org/t/1051/21  the Tafel core, Phase 6 wire
 *   forum.zchg.org/t/876/9    the unified HDGL-spiral substrate (double strand, echo, Psi_k)
 *   forum.zchg.org/t/876/10   the Fibonacci ring, counterless octave address
 * No library, no third-party code or concept beyond the C language, the
 * math library's sin / cos / atan2 and sockets of the operating system.
 *
 *   Xi = < Omega = (a, b) in Z[phi], s >           one hyper-state
 *   FIRE   (a, b) -> (a + b, a)                      Yang step
 *   WATER  (a, b) -> (b, a - b)                      its exact inverse
 *   AIR    (a, b) -> (2a - b, b - a), s -> s^2 - 2   epoch jump (mod 2^61 - 1)
 *   AIR^-1 (a, b) -> (a + b, a + 2b), s -> (s + 2)^((p+1)/4)
 *   EARTH  N_phi = -a^2 + ab + b^2 in {-1, +1};  N_E = a^2 + ab + b^2
 *   theta(Omega) = a * floor(2^64/phi) + b * 2 * floor(2^64/phi)   (Q0.64 phase)
 * Omega is held in 64-bit words that wrap; every identity above survives it.
 * Nothing is typed in as a magic number: phi is derived from x^2 = x + 1 in
 * integers, the tower's seed is read off the ring, G = 2 pi (2 - phi).
 *
 * The wire is waves: S strand waves of integer frequency 1..S over a block of
 * M samples, one byte a sample. A strand's phase (one of L levels) and
 * amplitude (one of R levels, the echo scales phi^-r) carry the data, on top
 * of a reference phase theta(Omega) the two ends compute alike. Plainly: the
 * samples are bytes; what makes it analog-shaped is that every strand's
 * value is a continuous phase and size read by projection, not a symbol
 * looked up in a table.
 */
#ifndef AETHER_H
#define AETHER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t a, b, s; } ae_xi_t;

/* ---- constants, derived ---- */
uint64_t ae_phi_q64(void);                    /* floor(2^64 / phi), from x^2 = x + 1 */
uint64_t ae_unit_q64(void);                   /* 2 * that, mod 2^64 */
double   ae_phi(void);                        /* Omega -> phi by the AXIOM, Omega <- 1 + 1/Omega */
double   ae_golden_angle(void);               /* G = 2 pi (2 - phi) */

/* ---- the operators ---- */
void     ae_fire(ae_xi_t *x);
void     ae_water(ae_xi_t *x);
void     ae_air(ae_xi_t *x);
void     ae_air_unstep(ae_xi_t *x);
uint64_t ae_norm_phi(const ae_xi_t *x);       /* as a wrapping word: 1 or 2^64-1 on the orbit */
uint64_t ae_norm_e(const ae_xi_t *x);
bool     ae_trinity(const ae_xi_t *x);        /* N_phi = +-1 */
bool     ae_oracle(const ae_xi_t *x, uint64_t expected_e);   /* both vantages */
uint64_t ae_theta(const ae_xi_t *x);          /* Q0.64 */
double   ae_theta_rad(uint64_t theta);
void     ae_unit(ae_xi_t *x);                 /* Omega at the unit (1, 0), s at the seed read off the ring */

/* ---- the Fibonacci ring: counterless octave address ---- */
typedef struct { uint64_t A, B; } ae_ring_t;
void     ae_ring_reset(ae_ring_t *r);                         /* (0, 1) */
void     ae_ring_advance(ae_ring_t *r);                       /* (A, B) -> (B, A + B) */
#define AE_RING_ORIGIN (-2)                                           /* the forced origin X = 0: the pair (0, 0), fixed by FIRE and WATER */
int      ae_ring_index(const ae_ring_t *r);                   /* K, recovered from (A, B) alone; AE_RING_ORIGIN for (0, 0); -1 if off the ring */
double   ae_ring_power(const ae_ring_t *r);                   /* P = A*phi + (B - A) = phi^K */
double   ae_ring_echo(const ae_ring_t *r);                    /* E = 1 / P; at the origin P = 0 and E = +inf (total inversion) */
double   ae_ring_angle(const ae_ring_t *r);                   /* K * G */

/* ---- keyed mix, on the ring and the tower only ---- */
void     ae_mix(const void *key, size_t klen, const void *a, size_t alen, const void *b, size_t blen,
                uint8_t *out, size_t olen);

/* ---- the wave link ---- */
#define AE_M        64                        /* samples in a wave (one step) */
#define AE_S        31                        /* strands: 2 S < M */
#define AE_L        32                        /* phase levels */
#define AE_R        4                         /* amplitude levels: phi^0 .. phi^-3 */
#define AE_BITS     (AE_S * (5 + 2))          /* data bits a wave carries: 217 */
#define AE_WAVES    16                        /* waves in a frame */
#define AE_VARIANTS 16                        /* shared spreads a wave may choose from */
#define AE_HDR      (2 + 1 + 2 + AE_WAVES / 2 + 4)         /* hint, waves, data length, variants (4 bits each), tag */
#define AE_FRAME_MAX (AE_HDR + AE_M * AE_WAVES)
#define AE_PAY_MAX  ((AE_BITS * AE_WAVES + 7) / 8)         /* 434 bytes */

typedef struct { ae_xi_t xi; uint64_t key[4]; uint64_t frames; uint64_t swept, refused, repeats; } ae_link_t;

void   ae_link_init(ae_link_t *l, const void *secret, size_t slen, uint64_t nonce);
/* encode up to AE_PAY_MAX bytes into one frame; returns the frame's length (0 if n == 0) */
size_t ae_send(ae_link_t *l, const uint8_t *data, size_t n, uint8_t *frame);
/* read one frame: returns the data length (>= 0), -1 refused (off the ring, or tag), -2 repeat */
int    ae_recv(ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data);

#endif
