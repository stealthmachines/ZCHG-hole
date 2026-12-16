/*
 * hdgl_wavecar.h - white-noise (stealth) carrier on the Tafel wire frames,
 * modulated by waves, not atoms (forum.zchg.org/t/1248 with the substrate
 * of /1039/17).
 *
 * x = m * w. The carrier w is white noise that is never coded. The
 * modulator m is a sum of S strand waves over the `cells` frames of a
 * block: strand j turns j+1 cycles over the block, and the data sets its
 * phase (one of L levels, Gray-coded) on top of a reference phase read
 * off the lattice itself, theta(Omega) of the wire state stepped j times
 * (the same at both ends, nothing sent). A frame's 245 data bytes are int8
 * noise samples whose variance is m at that frame. The reader takes the
 * frames' energies and reads each strand's phase by projection on its
 * cosine and sine: no library, no search, a phase is a continuous value.
 *
 * Plainly: the bytes on the wire are a digital stream of noise; the
 * information rides on how loud the noise is from frame to frame.
 */
#ifndef HDGL_WAVECAR_H
#define HDGL_WAVECAR_H

#include "hdgl_tafel.h"
#include <stddef.h>
#include <stdint.h>

#define HDGL_WC_SAMPLES 245              /* noise samples in a frame (HDGL_WIRE_DATA_MAX) */
#define HDGL_WC_CELLS_MAX 256
#define HDGL_WC_STRANDS_MAX 32

typedef struct {
    int    cells;                          /* frames in a block */
    int    S, L, pbits;                    /* strands, phase levels (power of 2), bits a strand */
    double depth;                          /* total modulation depth, m = 1 + depth * (sum of strands) */
} hdgl_wc_t;

int  hdgl_wc_init(hdgl_wc_t *c, int cells, int strands, int levels, double depth);
static inline int hdgl_wc_bits(const hdgl_wc_t *c) { return c->S * c->pbits; }

/* strand reference phases from the lattice: theta(Omega) stepped j times (Omega is not changed) */
void hdgl_wc_refs(const hdgl_wc_t *c, const hdgl_xi_t *xi, double ref[HDGL_WC_STRANDS_MAX]);

/* frame k of a block carrying sym[0..S-1] (each 0..L-1) */
void hdgl_wc_frame(const hdgl_wc_t *c, const unsigned *sym, const double *ref, int k, uint64_t *rng,
                   uint8_t out[HDGL_WC_SAMPLES]);

/* read the block's strands from its frames; amp[j] gets the strand's measured depth (may be NULL) */
void hdgl_wc_read(const hdgl_wc_t *c, const double *ref, const uint8_t (*frames)[HDGL_WC_SAMPLES],
                  unsigned *sym, double *amp);

#endif
