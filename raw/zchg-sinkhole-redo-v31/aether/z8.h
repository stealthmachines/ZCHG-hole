/*
 * z8.h - the counterless tunnel (the Z[phi]-SPIRAL8 TX / RX / LOCK / HEAL file).
 *
 * No frame counter, no sequence number, no length field, no hint, no tag,
 * no acknowledgement and no library. Both ends hold the same ring pair
 * (A, B) at 4096 bits, started from the shared seed, and each step of the
 * tunnel advances it, (A, B) -> (B, A + B). Everything a step needs is
 * read off the ring:
 *     THETA = the ring's phase digit (12 bits of theta(A,B))
 *     K     = the octave, read off the ring (the next digit, mod 8)
 *     a_K   = K G, G = 2 pi / phi^2
 *     PAR   = the Cassini parity N_phi(A,B), the alternating lock bit
 * A step carries one symbol N (7 bits of angle, 2 of radius on the echo
 * ladder phi^-r): TX_B = the radius r and the angle THETA + N, projected
 * onto the two opposing strands S+ at +a_K and S- at -a_K:
 *     S+ = r (cos(THETA + N + a_K), sin(THETA + N + a_K))     two bytes
 *     S- = r (cos(THETA + N - a_K), sin(THETA + N - a_K))     two bytes
 * The receiver turns each strand back by -/+ a_K and by THETA, and the two
 * must agree: that agreement replaces a CRC. A frame is the datagram:
 * its lock word (the parity and 15 bits read off the ring at its first
 * step, 2 bytes) and 4 bytes a step. Its length is the datagram's.
 *
 * HEAL: when the lock word does not match the local ring, the receiver
 * steps its ring forward (and back) probing neighbours until it does; the
 * distance it moved is exactly how many steps the wire lost.
 *
 * M: each step the octave's manifold is the barycentric subdivision of the
 * complete simplex on K + 1 vertices, and the step asserts what the file
 * asserts: more vertices, the same dimension, the same Euler
 * characteristic.
 *
 * Plainly: the wire carries bytes. The angle and size of a pair of bytes are
 * read by atan2 and hypot. A step is 4 bytes for 9 bits, because the second
 * strand repeats the first as its check.
 */
#ifndef Z8_H
#define Z8_H

#include "ae4.h"

#define Z8_SYMBITS 9
#define Z8_LOCK    2
#define Z8_STEP    4

typedef struct {
    ae4_xi_t R;                       /* the ring pair (A, B) at 4096 bits */
    uint64_t healed, lost_steps, bad_steps, refused;
} z8_t;

void   z8_init(z8_t *t, const void *seed, size_t slen);       /* SEED_A, SEED_B from the shared secret */
/* TX: m symbols (9 bits each, in the low bits of sym[i]); returns the frame length 2 + 4 m */
size_t z8_tx(z8_t *t, const uint16_t *sym, int m, uint8_t *frame);
/* RX: returns the symbols decoded (m), -1 refused (cannot lock), and writes the steps the wire lost
   before this frame to *gap; a step whose strands disagree is reported in bad[i] and its symbol is 0 */
int    z8_rx(z8_t *t, const uint8_t *frame, size_t flen, uint16_t *sym, uint8_t *bad, int64_t *gap);

/* DENSE steps (the hybrid): S+ and S- each carry their own 9-bit symbol, so a step is 18 bits for 4 bytes.
   The agreement check is spent differently: the last step of every group of 8 (and of the frame) carries,
   in its S- slot, a 9-bit check of the group's data symbols, folded by the ring's own mix. A group whose
   check fails has all its symbols reported bad. Capacity of m steps: 2m - ceil(m/8) data symbols. */
#define Z8D_MAXSTEPS 343          /* the most steps a dense frame holds: 643 data symbols, a frame of 1374 bytes (one packet) */
int    z8d_cap(int m);
size_t z8d_tx(z8_t *t, const uint16_t *sym, int nsym, uint8_t *frame);          /* pads to a whole step with 0x100 (no-op) */
int    z8d_rx(z8_t *t, const uint8_t *frame, size_t flen, uint16_t *sym, uint8_t *bad, int64_t *gap);   /* returns the data symbols */

/* M: the manifold assertion for octave K */
int    z8_manifold_ok(int K);

#endif
