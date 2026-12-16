/*
 * hdgl_step.h - bytes as STEP words on the seven-rung ladder.
 *
 * Derived from Josef's axiom program and libraries:
 *
 *   STEP(a,b) = (a+b, a)     every count is a sum of STEP positions
 *                            (Fibonacci numbers) with no two adjacent -
 *                            the Zeckendorf word. Written low to high and
 *                            closed by one more 1, a word always ends in
 *                            "11", the only place two STEPs touch, so
 *                            words need no lengths and no separators.
 *   library first            (fractal demo, library_first.py): both ends
 *                            hold the same living library and send only
 *                            an address in it. Here the library ranks
 *                            every byte by how often it has followed the
 *                            byte before it; a byte travels as the STEP
 *                            word of its rank, so what the library
 *                            predicts costs 2-4 bits. A repeat of the
 *                            byte before travels as one word for the
 *                            whole run (the FIX loop: stay on the point).
 *   ladder ticks             (ladder_codec.py, AWN-01): the words ride on
 *                            ticks of the S0..S6 ladder, each tick an
 *                            amplitude and a delay per rung - 14 values,
 *                            4 bits each here. hdgl_ladder_* gives the
 *                            analog values of a tick and peels them back.
 *
 * Both ends grow the library from the traffic itself, in the same order,
 * so it never crosses the wire. A block the library cannot shorten goes
 * as plain ticks (it still teaches the library).
 */
#ifndef HDGL_STEP_H
#define HDGL_STEP_H

#include <stddef.h>
#include <stdint.h>

#define HDGL_STEP_BLOCK      4096                    /* stream bytes per record */
#define HDGL_LADDER_RUNGS    7
#define HDGL_LADDER_TICK     7                       /* bytes per tick: 14 values x 4 bits */
#define HDGL_STEP_RECORD_MAX (((3 + HDGL_STEP_BLOCK + HDGL_LADDER_TICK - 1) / HDGL_LADDER_TICK) * HDGL_LADDER_TICK)

typedef struct {
    uint8_t  sym[256][256];    /* [context][rank] -> byte */
    uint8_t  pos[256][256];    /* [context][byte] -> rank */
    uint16_t cnt[256][256];    /* [context][byte] -> how often */
    uint8_t  prev;             /* the byte before, i.e. the context */
} hdgl_library_t;

void hdgl_library_init(hdgl_library_t *L);

/* Code n stream bytes as records ([varint len][record]) appended to out.
 * Returns bytes written, 0 if out_cap is too small. */
size_t hdgl_step_encode(hdgl_library_t *L, const uint8_t *data, size_t n, uint8_t *out, size_t out_cap);

typedef struct {
    uint8_t buf[2 + HDGL_STEP_RECORD_MAX];
    size_t  len;
} hdgl_step_dec_t;

/* Feed coded bytes in arrival order; decoded bytes go to out. Returns how
 * many, or -1 if a record is malformed. out_cap must allow every record
 * completed by this call: up to HDGL_STEP_BLOCK * (n / 4 + 2). */
long hdgl_step_decode(hdgl_library_t *L, hdgl_step_dec_t *d, const uint8_t *in, size_t n,
                      uint8_t *out, size_t out_cap);

/* ---- one ladder tick, as analog values ---------------------------------
 * Rung k: amplitude A_k = Aref_k (1 + 2 depth (x - 1/2)), delay
 * d_k = dnom_k + 2 drange (x - 1/2) turns, with x = (level + 1/2) / 16,
 * Aref_k = (sqrt(phi) r^phi)^k, dnom_0 = 1/4, dnom_k = k * golden turn
 * mod 1 (ladder_codec.py's defaults: r = .743, depth = .4, drange = .25). */
void hdgl_ladder_values(const uint8_t tick[HDGL_LADDER_TICK], double amp[HDGL_LADDER_RUNGS], double delay[HDGL_LADDER_RUNGS]);
/* Peel the 14 values back to the tick (nearest level on each rung). */
void hdgl_ladder_peel(const double amp[HDGL_LADDER_RUNGS], const double delay[HDGL_LADDER_RUNGS], uint8_t tick[HDGL_LADDER_TICK]);

#endif
