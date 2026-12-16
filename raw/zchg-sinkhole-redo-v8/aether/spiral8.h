/*
 * spiral8.h - the double-strand phi-spiral as the wire (forum.zchg.org/t/876/9, 876/10).
 *
 *   G      = 2 pi (2 - phi) = 2 pi / phi^2           golden angle        (Cycle 7)
 *   a_k    = k G                                      octave twist, k = 0..7
 *   S+(t)  = (r cos(th + a_k), r sin(th + a_k), l t)  the two strands     (Cycle 8)
 *   S-(t)  = (r cos(th - a_k), r sin(th - a_k), l t)  share one axis z = t
 *   ECHO   p_(k+1) = p_k / phi                        inward contraction
 *   Psi_(k+1) = sqrt(phi) r^phi e^(i 2 pi phi) Psi_k  the phase turns 2 pi phi a rung
 *
 * The link: a frame is 8 octaves (k = 0..7). Each step t of an octave puts
 * four bytes on the wire, (x+, y+, x-, y-): the two strands' points, one
 * point per strand. Each point is one symbol: its angle (64 levels) and its
 * radius (4 levels, the echo ladder phi^-r), 8 bits. The angle is measured
 * from a reference that both ends compute (theta(Omega), the octave's Psi
 * turn and the strand's twist, + a_k on S+, - a_k on S-), so nothing but the
 * data is sent. The sender fixes Omega's step per frame on the orbit, so a
 * frame belongs to one place on the orbit and a repeat or an off-orbit frame is refused.
 *
 * Plainly: the wire carries bytes. A strand's point is a pair of bytes whose
 * angle and size are read by atan2 and hypot; the information per byte is
 * 4.5 bits, so the wire is about 1.9 times the data.
 */
#ifndef SPIRAL8_H
#define SPIRAL8_H

#include "aether.h"

#define S8_OCT      8                       /* octaves per frame (k = 0..7) */
#define S8_STEPS    16                      /* steps t per octave */
#define S8_SYMS     (S8_OCT * S8_STEPS * 2)
#define S8_SYMBITS  9                       /* 7 of angle (128 levels), 2 of radius (4 levels) */
#define S8_PAY_MAX  (S8_SYMS * S8_SYMBITS / 8)   /* 288 bytes */
#define S8_BODY     (S8_OCT * S8_STEPS * 4)
#define S8_HDR      (2 + 2 + 4)
#define S8_FRAME_MAX (S8_HDR + S8_BODY)

size_t s8_send(ae_link_t *l, const uint8_t *data, size_t n, uint8_t *frame);
int    s8_recv(ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data);

#endif
