/*
 * hdgl_wire.h - the Tafel Phase 6/7 wire discipline for hdgl:// streams.
 *
 * From Josef's posts (forum.zchg.org t/1051 #21 "Tafel Phase 6",
 * t/1063 #9 "Tafel Phase 7"):
 *
 *   CHUNK_256    every frame is exactly 256 bytes on the wire
 *                [ projective_hint 2 | auth_tag 8 | payload 246 ]
 *   FIRE         one transmit step of Xi per frame
 *   EARTH        auth_tag = Trunc64(HMAC-SHA256(s||a||b, payload))
 *   AIR          epoch ratchet (a,b) -> (2a-b, b-a), s -> s^2-2 mod 2^61-1
 *   WATER        a receiver that has lost its place sweeps up to 16 steps
 *                to find the frame's state again by its projective hint
 *
 * Where the posts leave a detail open, this file picks one and says so:
 *   - projective_hint = the top 16 bits of the P7 psi phase theta(Omega)
 *     after this frame's FIRE (the frame's position on the wavefront).
 *   - s||a||b is s, a, b as little-endian 8-byte words (24-byte key).
 *   - Trunc64 = the first 8 bytes of the HMAC output.
 *   - AIR fires once every HDGL_WIRE_AIR_EVERY frames.
 *   - payload = 1 length byte + up to 245 stream bytes (rest zero), sent
 *     as is: the 85-atom delta alphabet the post names is not defined yet.
 *   - The sweep tries the next 16 states forward and the last 16 states
 *     back (kept as history, since folding makes WATER a lossy inverse).
 *
 * Each direction of each stream has its own Xi, seeded by HKDF from the
 * cluster secret and that direction's session nonce, so both ends step
 * the same spiral without sending any state.
 */
#ifndef HDGL_WIRE_H
#define HDGL_WIRE_H

#include "hdgl_tafel.h"
#include <stdint.h>
#include <stddef.h>

#define HDGL_WIRE_FRAME     256
#define HDGL_WIRE_HEADER    10
#define HDGL_WIRE_PAYLOAD   246
#define HDGL_WIRE_DATA_MAX  245           /* payload minus its length byte */
#define HDGL_WIRE_SWEEP     16
#define HDGL_WIRE_AIR_EVERY 1024          /* one epoch ratchet per 256 KiB of frames */

typedef struct {
    hdgl_xi_t xi;                           /* state of the NEXT frame to seal/open, before its FIRE */
    uint64_t  index;                        /* frames sealed/opened so far */
    hdgl_xi_t hist[HDGL_WIRE_SWEEP];        /* receiver: states of the last frames, for the backward sweep */
    uint64_t  hist_index[HDGL_WIRE_SWEEP];
    int       hist_n;
    uint64_t  sweeps;                       /* frames recovered by the sweep (receiver) */
} hdgl_wire_t;

void   hdgl_wire_init(hdgl_wire_t *w, const void *secret, size_t secret_len, uint64_t nonce);

/* Seal up to HDGL_WIRE_DATA_MAX bytes into one 256-byte frame. Returns len used. */
size_t hdgl_wire_seal(hdgl_wire_t *w, const uint8_t *data, size_t len, uint8_t out[HDGL_WIRE_FRAME]);

/* Open one frame. On success copies its stream bytes to data (>= 245 bytes)
 * and returns their count (0..245). Returns -2 for a frame already delivered
 * (it matches one of the last 16 states), -1 if no state within the sweep
 * authenticates it; in both cases the state is left untouched. */
int    hdgl_wire_open(hdgl_wire_t *w, const uint8_t in[HDGL_WIRE_FRAME], uint8_t *data);

#endif
