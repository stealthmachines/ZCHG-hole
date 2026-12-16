/*
 * s8lib.h - the spiral-addressed library: what both ends already hold does not cross.
 *
 * Both ends keep the same store of 32-byte chunks, addressed by slot (the
 * ring's index space: slots 0..65534). A chunk the sender knows the far end
 * holds goes as its slot, 2 bytes, not 32. A chunk the far end may not hold
 * goes as itself, 2 + 32 bytes, with the slot it is to be filed under, and
 * both ends file it. A slot counts as held only once the far end has said
 * the frame carrying it arrived (s8lib_ack); until then it is sent in full.
 * The carrier is the spiral wire (spiral8.h): all of this rides inside the
 * payload of one frame, so the strand points, the orbit step, the tag and
 * the refusals are unchanged.
 *
 *   payload: [count][bitmap x4][last length] then count items, in order:
 *            bit 0 = a literal: [slot lo, slot hi][32 bytes]
 *            bit 1 = a reference: [slot lo, slot hi]
 *   only the stream's last chunk may be short; it is a literal with slot 0xFFFF (not filed).
 */
#ifndef S8LIB_H
#define S8LIB_H

#include "spiral8.h"

#define S8L_CHUNK 32
#define S8L_SLOTS 65535
#define S8L_NONE  0xFFFFu
#define S8L_HASH  (1 << 17)
#define S8L_PEND  256
#define S8L_PMAX  32

typedef struct { uint64_t id; uint8_t data[S8L_CHUNK]; uint8_t held, confirmed; } s8l_slot_t;
typedef struct { uint64_t seq; int n; uint16_t slot[S8L_PMAX]; } s8l_pend_t;
typedef struct {
    s8l_slot_t *slot;                 /* S8L_SLOTS */
    struct s8l_he { uint64_t id; int32_t slot1; } *hash;   /* id -> slot + 1, 0 = empty */
    uint32_t    next;                 /* the next slot to file under */
    s8l_pend_t  pend[S8L_PEND];
    uint64_t    refs, literals, short_chunks;
} s8lib_t;

int    s8lib_init(s8lib_t *L);
void   s8lib_free(s8lib_t *L);
/* encode as much of in[0..n) as one frame holds; *used is what was taken; returns the frame length */
size_t s8lib_send(s8lib_t *L, ae_link_t *l, const uint8_t *in, size_t n, size_t *used, uint8_t *frame);
/* the far end says frame `seq` (the sender's frame count when it was sent) arrived */
void   s8lib_ack(s8lib_t *L, uint64_t seq);
/* returns bytes in out (up to S8L_CHUNK * 32), -1 refused, -2 repeat, -3 a reference to a slot not held (the sender then sends in full) */
int    s8lib_recv(s8lib_t *L, ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *out);
/* the sender forgets what it believed the far end held (after a refusal or a reset) */
void   s8lib_forget(s8lib_t *L);

#endif
