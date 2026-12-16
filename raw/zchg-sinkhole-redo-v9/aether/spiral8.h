/*
 * spiral8.h - two spirals along the tunnel, 4096 bits each (forum 876/9, 876/10, 768).
 *
 *   P  the sender's strand: unwinds, FIRE once a frame sent.
 *   Q  the recipient's strand: winds, WATER once a frame the sender knows arrived.
 * Each is a point of the Fibonacci orbit at 4096 bits (ae4.h), and the frame's
 * reference is the base-4096 digits of theta(P) + theta(Q): one digit,
 * 12 bits, for each symbol of the frame. So each end's turn modulates the
 * other's: the sender's reference moves with what the recipient has taken
 * in, and the recipient can follow it to any count because WATER and FIRE
 * undo each other. The frame header carries only that count (16 bits).
 *
 * The wire is the double strand of 876/9: octave k = 0..7 twists by a_k = kG,
 * G = 2 pi / phi^2; each step puts (x+, y+, x-, y-) on the wire, one point
 * per strand, each point a symbol of 9 bits (128 angles, 4 radii from the
 * echo ladder phi^-r); a frame is as many steps as its data needs.
 *
 * Plainly: the wire carries bytes; the angle of a pair of bytes is read by
 * atan2; the information per byte is 4.5 bits.
 */
#ifndef SPIRAL8_H
#define SPIRAL8_H

#include "ae4.h"

#define S8_OCT      8
#define S8_STEPS    16
#define S8_SYMS     (S8_OCT * S8_STEPS * 2)
#define S8_SYMBITS  9
#define S8_PAY_MAX  (S8_SYMS * S8_SYMBITS / 8)        /* 288 bytes */
#define S8_BODY     (S8_OCT * S8_STEPS * 4)
#define S8_HDR      10                                 /* hint 2, length 2, count 2, tag 4 */
#define S8_FRAME_MAX (S8_HDR + S8_BODY)

typedef struct {
    uint8_t  key[32];
    ae4_xi_t P, Q;
    uint64_t qcount;                  /* Q has been wound this many times */
    uint64_t frames;                  /* sender: frames sent; receiver: frames taken */
    uint64_t acked;                   /* the count of arrivals the sender knows of */
    uint64_t swept, refused, repeats;
} s8_link_t;

void   s8_link_init(s8_link_t *l, const void *secret, size_t slen, uint64_t nonce);
/* one more frame of the sender's is known to have arrived: Q winds */
void   s8_ack(s8_link_t *l);
size_t s8_send(s8_link_t *l, const uint8_t *data, size_t n, uint8_t *frame);
/* returns the data length, -1 refused (off the orbit, tag), -2 repeat */
int    s8_recv(s8_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data);

#endif
