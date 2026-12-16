/*
 * s8lib.h - the library the two spirals learn: what both ends hold does not cross,
 * and what they have seen follow what, goes as one reference.
 *
 * Both ends keep the same store of 32-byte chunks by slot. Each slot also
 * records which slot followed it in the stream; both ends learn that link
 * from the chunks that arrive, so a repeated run of chunks is one
 * reference: a slot and how many successors to follow. A slot, and a link,
 * counts as held only once the far end has acknowledged the frame that
 * carried it (s8lib_ack); until then it is sent in full.
 *
 *   payload: [count][bitmap x4][last length] then count items:
 *            bit 0 = a literal: [slot lo, slot hi][32 bytes]
 *            bit 1 = a reference: [slot lo, slot hi][run]   run = successors to follow
 *   only the stream's last chunk may be short; it is a literal with slot 0xFFFF (not filed).
 * One frame in flight (stop and wait): the sender's first chunk of a frame
 * follows the last chunk of the last acknowledged frame.
 */
#ifndef S8LIB_H
#define S8LIB_H

#include "spiral8.h"

#define S8L_CHUNK 32
#define S8L_SLOTS 65535
#define S8L_NONE  0xFFFFu
#define S8L_HASH  (1 << 17)
#define S8L_PEND  256
#define S8L_PMAX  40
#define S8L_OUT_MAX (S8L_CHUNK * 1024)         /* most chunks one frame may expand to */

typedef struct { uint64_t id; uint8_t data[S8L_CHUNK]; uint8_t held, confirmed, link_ok; uint16_t next; } s8l_slot_t;
typedef struct { uint64_t seq; int n; uint16_t slot[S8L_PMAX]; int nl; uint16_t lp[S8L_PMAX], lc[S8L_PMAX]; uint16_t last; } s8l_pend_t;
typedef struct {
    s8l_slot_t *slot;
    struct s8l_he { uint64_t id; int32_t slot1; } *hash;
    uint32_t    next;
    uint16_t    prev;                     /* sender: last slot of the last acknowledged frame; receiver: last slot taken */
    s8l_pend_t  pend[S8L_PEND];
    uint64_t    refs, literals, runs, run_chunks, short_chunks;
} s8lib_t;

int    s8lib_init(s8lib_t *L);
void   s8lib_free(s8lib_t *L);
size_t s8lib_send(s8lib_t *L, s8_link_t *l, const uint8_t *in, size_t n, size_t *used, uint8_t *frame);
void   s8lib_ack(s8lib_t *L, s8_link_t *l, uint64_t seq);          /* also winds the strand Q */
/* returns bytes in out (up to S8L_OUT_MAX), -1 refused, -2 repeat, -3 a reference not held */
int    s8lib_recv(s8lib_t *L, s8_link_t *l, const uint8_t *frame, size_t flen, uint8_t *out);
void   s8lib_forget(s8lib_t *L);

#endif
