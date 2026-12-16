/*
 * hdgl_mate.h - two nodes' lattices mated through the pipe.
 *
 * Each node runs the same lattice of strands (forum 1039: phase
 * oscillators advanced by dt = phi^-1 from the seed frequencies, read by
 * phase). The reference advance is shared and never sent.
 *
 * A step: the data sets each strand's phase (one of L phases) and its
 * amplitude (one of R levels across 1039's r_dim range 0.3 .. 1.0). All strands
 * sound together as ONE wave of M samples; strand j turns j + 1 whole
 * cycles in the step, so the wave's sum over the step is exactly zero (no
 * net momentum) while its phases hold the data. The samples are what
 * crosses the wire (8 bits each), spread across packets.
 *
 * The receiver's strands settle together on the one wave that best fits the
 * samples that arrived (least squares over all strands), and the data is
 * read from its own strands' phases against the shared reference.
 */
#ifndef HDGL_MATE_H
#define HDGL_MATE_H

#include <stdbool.h>
#include <stdint.h>

#define MATE_MAXM   128
#define MATE_MAXS   63

typedef struct {
    int M;          /* samples a step */
    int S;          /* strands */
    int L;          /* phases a strand (power of 2) */
    int R;          /* amplitude levels a strand (power of 2; 1 = phase only) */
    int pbits, abits, bits;   /* bits a strand: phase, amplitude, both */
    int Q;          /* grid mode: the strand's phase and size together are one of Q x Q points (0: rings) */
    double gain;    /* sample scale */
    bool keyed;     /* the spreads come from a secret key both ends hold (see hdgl_mate_key) */
    uint8_t key[32];
} hdgl_mate_t;

int  hdgl_mate_init(hdgl_mate_t *c, int M, int S, int L, int R);
/* grid mode: strand j's wave is a cos + b sin with (a, b) on an even Q x Q grid */
int  hdgl_mate_init_grid(hdgl_mate_t *c, int M, int S, int Q);
/* Key the lattice. Each step's value spread and phase spread are then drawn
 * from HMAC-SHA256(key, step) instead of the public formula, so without the
 * key the waves read as noise. This is a keyed stream cipher (digital); the
 * same key must never encode two different streams. */
int  hdgl_mate_key(hdgl_mate_t *c, const uint8_t key[32]);   /* -1: more than 32 strands */
int  hdgl_mate_step_bits(const hdgl_mate_t *c);                 /* S * bits */
/* the shared reference phase of strand j at step n (never sent) */
double hdgl_mate_ref(int j, uint64_t n);
/* sym[j]: strand j's data value (bits wide); Gray-mapped onto phase and amplitude */
void hdgl_mate_encode(const hdgl_mate_t *c, uint64_t n, const unsigned *sym, int8_t *x);
/* returns the number of samples used; sym[j] gets strand j's data value back */
int  hdgl_mate_decode(const hdgl_mate_t *c, uint64_t n, const int8_t *x, const bool *have, unsigned *sym);

#endif
