/*
 * hdgl_wave.h - atoms as packets that combine into one analog waveform.
 *
 * From forum post 1248 (static_mod v6: "library atoms are the symbol
 * vocabulary; carrier noise is transport") and 1271 #2 (the 85-atom library,
 * keyed selection):
 *   - Each symbol picks one atom from the distinguishable part of the #2
 *     library; which atom stands for which value is shifted per symbol by
 *     the session key (atom_for_symbol), so the mapping is secret.
 *   - The atom shapes a white Gaussian carrier both ends draw from the
 *     session key (never sent): x[m] = atom(u_m) * carrier[m], u_m = (m + 1/2) / M.
 *   - The waveform's samples go on the wire as 8-bit values, interleaved:
 *     packet p of a group holds samples m = p, p + P, p + 2P, ... of every
 *     symbol in the group.
 *   - The receiver puts back whatever packets arrive, and reads each symbol
 *     from the shape: the atom whose shaped carrier is nearest the samples it
 *     has. A lost packet takes samples away from many symbols; it does not
 *     take any symbol away, and nothing is sent again.
 */
#ifndef HDGL_WAVE_H
#define HDGL_WAVE_H

#include "hdgl_atoms.h"
#include <stdbool.h>
#include <stdint.h>

#define HDGL_WAVE_MAXM 256

typedef struct {
    hdgl_atom_lib_t lib;
    hdgl_atom_session_t sess;
    int M;                                   /* samples a symbol */
    int S, bits;                             /* distinguishable atoms used (2^bits) */
    int alpha[HDGL_ATOM_N];                  /* their library indices */
    float T[HDGL_ATOM_N][HDGL_WAVE_MAXM];    /* atom shapes at the sample points */
    int distinct;                            /* distinguishable atoms found */
} hdgl_wave_t;

#define HDGL_WAVE_SCALE (127.0 / 7.0)

int  hdgl_wave_init(hdgl_wave_t *w, const void *secret, size_t len, uint64_t nonce, int M, double max_cos);
/* symbol n carrying value v (< 2^bits) -> M samples */
void hdgl_wave_encode(const hdgl_wave_t *w, uint64_t n, unsigned v, int8_t *x);
/* the samples that arrived (have[m]) -> value */
unsigned hdgl_wave_decode(const hdgl_wave_t *w, uint64_t n, const int8_t *x, const bool *have);

#endif
