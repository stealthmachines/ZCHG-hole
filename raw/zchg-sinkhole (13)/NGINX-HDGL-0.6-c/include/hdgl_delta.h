/* hdgl_delta.h - Shared-state HKDF predictive residual encoder */
#ifndef HDGL_DELTA_H
#define HDGL_DELTA_H

#include "hdgl_atoms.h"
#include <stdint.h>
#include <stddef.h>

#define HDGL_BLOCK_SIZE 256  /* Fixed logical block size (bytes) */

typedef struct {
    const uint8_t *dict;     /* Shared synchronized dictionary buffer */
    size_t dict_len;         /* Must be >= HDGL_BLOCK_SIZE */
} hdgl_dict_t;

#define HDGL_DELTA_CANDIDATES 16  /* best-of-K offset search, sender side only */

size_t hdgl_delta_encode(
    const hdgl_atom_session_t *sess,
    const hdgl_atom_lib_t *lib,
    const hdgl_dict_t *dict,
    uint64_t symbol_index,
    const uint8_t plain[HDGL_BLOCK_SIZE],
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_atom_idx
);

int hdgl_delta_decode(
    const hdgl_atom_session_t *sess,
    const hdgl_dict_t *dict,
    uint64_t symbol_index,
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t plain[HDGL_BLOCK_SIZE]
);

#endif /* HDGL_DELTA_H */
