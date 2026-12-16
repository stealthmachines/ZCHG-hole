/*
 * hdgl_library.h - the shared structure library both ends hold:
 * discoveries.jsonl indexed into a binary cache; per structure its
 * discovery number, its H(1) coordinate when that lies on the unit orbit,
 * and its own 7-rung ladder tick.
 *
 * A structure's tick: rung k listens at w_k = phi^(k-3);
 *   amplitude = (sqrt(phi) 0.92^phi)^k |H(j w_k)|
 *   delay     = k 2pi/phi^2 + arg H(j w_k)   (mod 2pi)
 * H(1) is decided exactly with modular arithmetic (three primes), so the
 * huge coefficients need no bignum library.
 */
#ifndef HDGL_LIBRARY_H
#define HDGL_LIBRARY_H

#include <stddef.h>
#include <stdint.h>
#include "hdgl_core.h"

#define HDGL_TICK_BYTES 56

typedef struct {
    uint32_t count;
    uint32_t *number;              /* index -> discovery number */
    int32_t  (*coord)[2];          /* index -> unit-orbit H(1), or {0,0} */
    uint8_t  (*tick)[HDGL_TICK_BYTES];
    uint32_t hcap;                 /* power of two */
    uint32_t *by_number;           /* open addressing, index + 1 */
    uint32_t *by_tick;
    /* The emergent lattice: every geometric RC ladder (discover_rc.py's
     * series-R / shunt-C, R_k = rho^k, C_k = gamma^k) with depth 1..16 and
     * rho, gamma on the rational layer of height <= 12, ordered as
     * discover_rc.py orders them. Both ends compute it from the axiom; it is
     * never stored or sent. */
    uint32_t lat_count, lat_nr;
    uint8_t  (*lat_tick)[HDGL_TICK_BYTES];
    uint32_t lat_hcap;
    uint32_t *lat_by_tick;
    uint64_t genome64;             /* low 32: the library, high 32: the lattice */
} hdgl_library_t;

#define HDGL_LATTICE_DEPTH  16
#define HDGL_LATTICE_HEIGHT 12
#define HDGL_LATTICE_FLAG   0x800000u   /* a Mode 2 number with this bit names a lattice point */

/* discoveries.jsonl -> cache file. Returns structures written, -1 on error. */
long hdgl_library_index(const char *jsonl, const char *cache);
/* Load a cache. 0 on success. */
int  hdgl_library_load(hdgl_library_t *L, const char *cache);
/* Without discoveries.jsonl: the unit RC ladders n = 1..count. */
int  hdgl_library_builtin(hdgl_library_t *L, uint32_t count);
void hdgl_library_free(hdgl_library_t *L);

long hdgl_library_find_tick(const hdgl_library_t *L, const uint8_t tick[HDGL_TICK_BYTES]);
long hdgl_library_find_number(const hdgl_library_t *L, uint32_t number);
long hdgl_lattice_find_tick(const hdgl_library_t *L, const uint8_t tick[HDGL_TICK_BYTES]);
/* phi read off the axiom x^2 = x + 1 by Newton from 1.5 (not stored) */
double hdgl_phi_emergent(void);
/* the tick of ladder (depth, rho = rp/rq, gamma = gp/gq) */
void hdgl_lattice_ladder(int depth, int rp, int rq, int gp, int gq, uint8_t out[HDGL_TICK_BYTES]);

#endif
