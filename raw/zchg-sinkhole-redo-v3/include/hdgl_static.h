/*
 * hdgl_static.h - white-noise (stealth) carrier for the hdgl:// frames.
 *
 * From "White Noise (Stealth) Transmission Using Fractal Library"
 * (forum.zchg.org/t/1248): x[n] = m[n] * w[n]. The carrier w is white
 * noise that is never coded (any seed, nothing of it crosses the wire as
 * information); the information is the modulator m, a library atom
 * (Cantor / Thue-Morse gate x Weierstrass AM, hdgl_atoms.h) that shapes
 * the carrier's variance from frame to frame. The receiver reads the
 * frames' energies and finds the atom by pursuit (correlation of the
 * energy envelope with every atom's envelope).
 *
 * Fit to the protocol:
 *   - one atom spans `cells` Tafel-wire frames (hdgl_wire.h); a frame's
 *     245 data bytes are int8 noise samples whose variance is the atom's
 *     envelope at that frame
 *   - the atom's phase window is shifted by the lattice itself: the Q0.64
 *     phase theta(Omega) of the wire state at the symbol's first frame
 *     (hdgl_tafel.h), the same at both ends with nothing sent, so the
 *     envelope of a given atom is never the same twice
 *   - which atom a value means is rotated per symbol by the session key
 *     (hdgl_atom_for_symbol), as hdgl_atoms.h describes
 * Plainly: the bytes on the wire are a digital stream of noise; the
 * information rides on how the noise's loudness varies over frames.
 */
#ifndef HDGL_STATIC_H
#define HDGL_STATIC_H

#include "hdgl_atoms.h"
#include <stddef.h>
#include <stdint.h>

#define HDGL_STATIC_SAMPLES 245          /* noise samples in a frame (HDGL_WIRE_DATA_MAX) */
#define HDGL_STATIC_CELLS_MAX 256

typedef struct {
    const hdgl_atom_lib_t *lib;
    int     cells;                        /* frames per atom */
    size_t  alphabet[HDGL_ATOM_MAX];      /* one library atom for every distinguishable class */
    size_t  n_alpha;
    int     bits;                         /* floor(log2 n_alpha): bits a symbol carries */
} hdgl_static_t;

/* Group atoms whose envelopes correlate above `equiv` (0.999 in the post)
 * into one class; the alphabet holds one atom per class. */
int  hdgl_static_init(hdgl_static_t *s, const hdgl_atom_lib_t *lib, int cells, double equiv);

/* Frame k (0..cells-1) of atom `atom`, its phase window turned by `shift`
 * (a fraction of the window). Noise from *rng (xorshift state, any seed). */
void hdgl_static_frame(const hdgl_static_t *s, size_t atom, double shift, int k, uint64_t *rng,
                       uint8_t out[HDGL_STATIC_SAMPLES]);

/* Pursuit: the alphabet atom whose envelope best fits the `cells` frames'
 * energies. *r2 gets the fraction of the energy variance it explains. */
size_t hdgl_static_read(const hdgl_static_t *s, double shift, const uint8_t (*frames)[HDGL_STATIC_SAMPLES],
                        double *r2);

/* shift for a symbol from the wire state's phase: theta / 2^64 */
static inline double hdgl_static_shift(uint64_t theta) { return (double)(theta >> 11) / 9007199254740992.0; }

#endif
