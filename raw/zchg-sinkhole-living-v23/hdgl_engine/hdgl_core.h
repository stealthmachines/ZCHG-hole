/*
 * hdgl_core.h - the HDGL engine's hot path (Josef's architectural
 * directive "Pure analog-over-digital HDGL engine", 2026-12-11).
 *
 * One state register Omega = (a, b) in Z[phi] with its Lucas epoch trace s,
 * stepped by the axiom program:
 *   org 0; Omega rq 1; reset: AXIOM; T(x)=1+1/x; S(x)=1/(x-1); DUAL(x)=1-x;
 *   STEP(a,b)=(a+b,a); NORM(a,b)=b^2+ab-a^2; ROT90(z)=z*i; NULL(z)=z+(-z);
 *   .loop: FIX; bra .loop
 *
 * Wire: a 16-byte coordinate header per tick, plus a 56-byte 7-rung ladder
 * tick (14 float32) only when the tick is not a library hit (Mode 1).
 * Everything here is zero-allocation; the caller owns every buffer.
 */
#ifndef HDGL_CORE_H
#define HDGL_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HDGL_MERSENNE_61  ((1ULL << 61) - 1ULL)
#define HDGL_P61_SQRT_EXP (1ULL << 59)            /* (p + 1) / 4: square roots mod p, p = 7 mod 8 */
#define HDGL_ATOMS        85

enum { HDGL_MODE_LIBHIT = 0, HDGL_MODE_FULL7 = 1, HDGL_MODE_SPARSE = 2, HDGL_MODE_DUAL = 3 };

typedef struct { int64_t a, b; uint64_t s; } hdgl_xi_t;

typedef struct __attribute__((packed)) {
    int32_t  a;            /* Z[phi] coordinate a */
    int32_t  b;            /* Z[phi] coordinate b */
    uint64_t s_and_mode;   /* [60:0] Lucas trace s mod 2^61-1, [63:61] mode */
} hdgl_coord_header_t;     /* 16 bytes */

typedef struct __attribute__((packed)) {
    float amp[7];          /* S0..S6 rung amplitudes */
    float delay[7];        /* S0..S6 golden-angle delays */
} hdgl_ladder_tick_t;      /* 56 bytes, sent only in Mode 1 */

uint64_t hdgl_mod_pow61(uint64_t base, uint64_t exp);
int64_t  hdgl_norm_phi(const hdgl_xi_t *st);           /* N_phi = b^2 + ab - a^2 */
int64_t  hdgl_norm_e(const hdgl_xi_t *st);             /* N_E   = a^2 + ab + b^2 */
bool     hdgl_oracle_collapse(const hdgl_xi_t *st, int64_t exp_e);
void     hdgl_fire_step(hdgl_xi_t *st);                /* STEP(a,b) = (a+b, a) */
void     hdgl_unstep(hdgl_xi_t *st);                   /* S: (a,b) = (b, a-b) */
void     hdgl_air_unstep(hdgl_xi_t *st);               /* Yin^-1 on the trace */
uint64_t hdgl_trace_next(uint64_t s);                  /* s -> s^2 - 2 mod p */
/* Q0.64 golden-phase mix of a payload's u32 words, mod 2^61-1. The wire
 * carries s + mix: any single-bit change in the payload moves s off the
 * trace chain, so the receiver refuses it at no extra wire cost. */
uint64_t hdgl_payload_mix(const void *payload, size_t words);
uint64_t hdgl_trace_prev(uint64_t s);                  /* +-sqrt(s + 2) mod p */
uint8_t  hdgl_psi_atom_index(const hdgl_xi_t *st);     /* Q0.64 phase -> atom 0..84 */

size_t   hdgl_pack_batch(uint8_t *dst, size_t cap, const hdgl_xi_t *pts, const uint8_t *modes,
                         const hdgl_ladder_tick_t *ticks, size_t n);
/* Same, plus Mode 2 (Sparse) and Mode 3 (Dual): the header is followed by
 * a u32 (refs[i]) instead of the 56-byte ladder. */
size_t   hdgl_pack_batch_ex(uint8_t *dst, size_t cap, const hdgl_xi_t *pts, const uint8_t *modes,
                            const hdgl_ladder_tick_t *ticks, const uint32_t *refs, size_t n);
/* Unpack one datagram. Every header must pass the ORACLE gate; returns the
 * number of ticks, or -(index+1) of the first tick that fails the gate or
 * is truncated. ticks[i] is filled for Mode 1, refs[i] for Mode 2. */
long     hdgl_unpack_batch(const uint8_t *src, size_t len, hdgl_xi_t *pts, uint8_t *modes,
                           hdgl_ladder_tick_t *ticks, uint32_t *refs, size_t max);
/* Epoch gap: how many trace steps lie from `last` to `s` (1 = the next
 * tick, 0 = not found within `window`). Each step found is also checked
 * backwards with Yin^-1. */
uint32_t hdgl_epoch_gap(uint64_t last, uint64_t s, uint32_t window);

/* Unit-orbit addressing: library entry k <-> a point with N_phi = +-1 that
 * fits int32 (consecutive Fibonacci pairs, both signs, both directions). */
size_t   hdgl_orbit_count(void);
bool     hdgl_orbit_point(size_t k, hdgl_xi_t *out);
long     hdgl_orbit_index(const hdgl_xi_t *st);       /* -1 if not on the table */

void     run_hdgl_self_verification(void);

#endif
