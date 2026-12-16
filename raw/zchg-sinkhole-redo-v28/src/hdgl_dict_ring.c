#include "hdgl_dict_ring.h"
#include <stdlib.h>
#include <string.h>

int hdgl_dict_ring_init(hdgl_dict_ring_t *ring, size_t capacity_blocks) {
    ring->slots = calloc(capacity_blocks, HDGL_BLOCK_SIZE);
    if (!ring->slots) return -1;
    ring->capacity_blocks = capacity_blocks;
    ring->filled_blocks = 0;
    ring->next_slot = 0;
    return 0;
}

void hdgl_dict_ring_free(hdgl_dict_ring_t *ring) {
    free(ring->slots);
    ring->slots = NULL;
}

void hdgl_dict_ring_append(hdgl_dict_ring_t *ring, const uint8_t block[HDGL_BLOCK_SIZE]) {
    memcpy(ring->slots + ring->next_slot * HDGL_BLOCK_SIZE, block, HDGL_BLOCK_SIZE);
    ring->next_slot = (ring->next_slot + 1) % ring->capacity_blocks;
    if (ring->filled_blocks < ring->capacity_blocks) ring->filled_blocks++;
}

hdgl_dict_t hdgl_dict_ring_view(const hdgl_dict_ring_t *ring) {
    /* Note: this exposes [0, filled_blocks) in slot order, not strict
     * chronological order once the ring has wrapped - fine for our use,
     * since derive_prediction only needs *some* stable, shared ordering
     * both ends agree on, not recency ordering. */
    hdgl_dict_t d = { ring->slots, ring->filled_blocks * HDGL_BLOCK_SIZE };
    return d;
}

int hdgl_dict_ring_get(const hdgl_dict_ring_t *ring, uint64_t next_symbol,
                       uint64_t want_symbol, uint8_t out[HDGL_BLOCK_SIZE]) {
    if (want_symbol >= next_symbol) return -1;                         /* not written yet */
    uint64_t oldest = next_symbol > ring->filled_blocks ? next_symbol - ring->filled_blocks : 0;
    if (want_symbol < oldest) return -1;                               /* aged out by wraparound */
    size_t slot = (size_t)(want_symbol % ring->capacity_blocks);
    memcpy(out, ring->slots + slot * HDGL_BLOCK_SIZE, HDGL_BLOCK_SIZE);
    return 0;
}
