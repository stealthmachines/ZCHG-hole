/*
 * hdgl_delta.h - forum post 1271 #3 (predictive residual), as written.
 *
 * Both ends hold the same dictionary and session. For block n both derive
 *   digest = HMAC-SHA256(session_key, "pred" || n as 8 bytes LE)
 *   start  = (digest[0..7] as u64 LE) % (dict_len - 256)   (0 if that is 0)
 *   P_n    = dict[start .. start + 256)
 * and the sender sends R_n = B_n XOR P_n as
 *   EXACT  0x00                       1 byte       (R_n = 0)
 *   SPARSE 0x01 count (off, val)*     2 + 2 count  (count <= 127)
 *   RAW    0x02 R_n                   257 bytes
 * The dictionary here: post #3 allows "a pre-shared corpus, model state, or
 * sliding window"; this one starts from the #4 lattice blocks (pre-shared,
 * never sent) and then slides over the traffic both ends have exchanged.
 */
#ifndef HDGL_DELTA_H
#define HDGL_DELTA_H

#include "hdgl_atoms.h"
#include <stddef.h>
#include <stdint.h>

#define HDGL_BLOCK_SIZE    256
#define DELTA_FLAG_EXACT   0x00
#define DELTA_FLAG_SPARSE  0x01
#define DELTA_FLAG_RAW     0x02
#define HDGL_DELTA_MAX     (1 + HDGL_BLOCK_SIZE)

typedef struct {
    uint8_t *buf;            /* 2 * cap bytes; the dictionary is buf[off .. off + len) */
    size_t   cap, off, len;
} hdgl_dict_t;

int    hdgl_dict_init(hdgl_dict_t *d, size_t cap);
void   hdgl_dict_free(hdgl_dict_t *d);
void   hdgl_dict_append(hdgl_dict_t *d, const uint8_t *p, size_t n);   /* the oldest bytes slide out */

void   hdgl_delta_predict(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n, uint8_t pred[HDGL_BLOCK_SIZE]);
size_t hdgl_delta_encode(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n,
                         const uint8_t plain[HDGL_BLOCK_SIZE], uint8_t *out, size_t cap);
int    hdgl_delta_decode(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n,
                         const uint8_t *in, size_t len, uint8_t plain[HDGL_BLOCK_SIZE]);
/* bytes in the frame that starts with these bytes, or 0 if not yet known (need more) */
size_t hdgl_delta_frame_len(const uint8_t *p, size_t have);

#endif
