/*
 * hdgl_dict_ring.h - causal, self-building dictionary for hdgl_delta.
 *
 * Both ends append every block's PLAINTEXT to the ring immediately after
 * it is known (sender: before encoding; receiver: right after decode -
 * both have identical bytes, so no extra sync traffic is needed to keep
 * the two rings identical). Prediction can only ever reference blocks
 * already in the ring (causal), which is why early traffic in a session
 * won't compress - the dictionary has to warm up on real content first.
 */
#ifndef HDGL_DICT_RING_H
#define HDGL_DICT_RING_H

#include "hdgl_delta.h"
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint8_t *slots;       /* capacity_blocks * HDGL_BLOCK_SIZE */
    size_t   capacity_blocks;
    size_t   filled_blocks; /* <= capacity_blocks */
    size_t   next_slot;     /* next write position (wraps) */
} hdgl_dict_ring_t;

int  hdgl_dict_ring_init(hdgl_dict_ring_t *ring, size_t capacity_blocks);
void hdgl_dict_ring_free(hdgl_dict_ring_t *ring);

/* Append the plaintext of one block (always call this, on both ends,
 * for every block, in the same order - that's what keeps them in sync). */
void hdgl_dict_ring_append(hdgl_dict_ring_t *ring, const uint8_t block[HDGL_BLOCK_SIZE]);

/* Snapshot of currently-valid (already-seen) history, for use as the
 * dict argument to hdgl_delta_encode/decode. Only ever covers filled
 * blocks - never uninitialized ring slots. */
hdgl_dict_t hdgl_dict_ring_view(const hdgl_dict_ring_t *ring);

/* Random access by ABSOLUTE symbol index (not ring-relative position),
 * for desync recovery (hdgl_tunnel_send_resync/apply_resync): every
 * append so far has been exactly one block for one consecutive absolute
 * symbol, in order, so the physical slot for any given absolute index is
 * simply (index mod capacity_blocks) - the only question is whether that
 * slot still holds THAT index's block or has since been overwritten by
 * wraparound. next_symbol is the absolute index of the next slot this
 * ring's owner has not yet written (i.e. hdgl_tunnel_t.next_symbol at
 * the moment of the call). Returns 0 and fills out[] if want_symbol is
 * still held (next_symbol - filled_blocks <= want_symbol < next_symbol),
 * -1 if it was never written or has already aged out of the ring. */
int hdgl_dict_ring_get(const hdgl_dict_ring_t *ring, uint64_t next_symbol,
                       uint64_t want_symbol, uint8_t out[HDGL_BLOCK_SIZE]);

#endif
