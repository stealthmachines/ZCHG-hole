/*
 * dna.h - the DNA that replaces the library (MINE_INVARIANTS / SYNTHESIZE_AND_VERIFY of the kernel file).
 *
 * There is no store of chunks and no table of what was sent. There is a
 * genome: the set of invariants both ends have mined from the stream they
 * share, held at ring addresses.
 *
 *   H            the history: the last ORDER bytes.
 *   address      the ring folded over H: the Fibonacci ring takes in each byte
 *                (a += byte + 1, then (a, b) -> (a + b, a)), the Lucas tower
 *                s -> s^2 - 2 mod 2^61 - 1 takes in the ring, and the tower's
 *                bits are the address. The same history is always at the same address.
 *   OBS          what the step saw: (address, byte).
 *   MINE_INVARIANTS(OBS)       an address names a byte: the invariant "after
 *                this history comes this byte". New address: the invariant is a CANDIDATE.
 *   SYNTHESIZE_AND_VERIFY      the genome speaks for a byte only as a rule it has
 *                already synthesized; the byte that then arrives verifies it
 *                (a CANDIDATE that holds becomes VERIFIED) or refutes it
 *                (the invariant is replaced by the byte that refuted it, as a CANDIDATE).
 * The wire carries what the genome did not already say: a run of bytes the
 * genome predicted and the stream confirmed goes as one symbol (HIT, a run
 * length), and a byte it did not predict goes as itself (LITERAL). Both
 * ends run the same genome over the same bytes, so both hold the same
 * invariants; nothing else is sent.
 *
 * A step of the tunnel carries 9 bits: bit 8 set = HIT with a run of 1..255
 * in the low 8 bits, clear = LITERAL with the byte.
 *
 * A frame the far end did not take is rolled back (dna_rollback) and its
 * bytes encoded again from the genome as it was; a frame it took is
 * committed. Plainly: this is a learned predictor over the last 8 bytes,
 * addressed by the lattice's own fold; it is not analog and it keeps its
 * invariants in memory like any model does.
 */
#ifndef DNA_H
#define DNA_H

#include <stddef.h>
#include <stdint.h>

#define DNA_ORDER 8
#define DNA_BITS  22
#define DNA_JOURNAL 70000

typedef struct { uint8_t byte, state; uint16_t chk; } dna_e;       /* state 0 empty, 1 candidate, 2 verified */
typedef struct { uint32_t idx; dna_e old; } dna_j;
typedef struct {
    dna_e *tab;
    uint64_t *nx;                                                      /* the memo: for an entry, where the history that follows its byte lives (idx | chk << 22 | 1 << 63); derived, never sent */
    uint64_t fp;                                                       /* the genome's fingerprint, kept as it changes (xor over the used entries) */
    int64_t pend; int nomemo;
    uint8_t hist[DNA_ORDER], hist0[DNA_ORDER];
    uint32_t ca_idx; uint16_t ca_chk; int ca_ok;                       /* the address of the current history, kept until the history moves */
    dna_j *jr; size_t jn; int journaling;
    uint64_t hits, literals, runs, refuted, verified;
} dna_t;

int  dna_init(dna_t *d, int journaling);
void dna_free(dna_t *d);
/* encode up to n bytes into at most max symbols (9 bits each); *used = bytes taken; returns symbols */
int  dna_encode(dna_t *d, const uint8_t *in, size_t n, uint16_t *sym, int max, size_t *used);
/* decode m symbols; returns bytes written, or -1 if a HIT names an address the genome does not hold */
long dna_decode(dna_t *d, const uint16_t *sym, int m, uint8_t *out);
void dna_commit(dna_t *d);
void dna_rollback(dna_t *d);

/* The genome keeps learning across sessions and is bounded: the table is DNA_BITS wide whatever the traffic, so it can only fill, never grow.
   dna_reset_history starts a session: the learned table stays, the history goes back to the start.
   dna_fingerprint names the table; the two ends compare it at the start of a session and keep the genome only if they agree.
   dna_save writes the used entries and their memo (atomically, with a checksum); dna_load: 0 loaded, 1 no such file, -1 refused (the genome is left empty). */
void     dna_reset_history(dna_t *d);
uint64_t dna_fingerprint(const dna_t *d);
int      dna_save(const dna_t *d, const char *path);
int      dna_load(dna_t *d, const char *path);

#endif
