/*
 * hdgl_carrier.h - real traffic as analog ladder ticks (ladder_codec.py).
 *
 * A tick's 14 values are the 7 stage amplitudes and 7 stage delays of the
 * S0..S6 ladder. Each carries one analog value x in [0, 1]:
 *     A_k = Aref_k * (1 + 2*depth*(x - 1/2))     Aref_k = (sqrt(phi) * r^phi)^k
 *     d_k = dnom_k + 2*range*(x - 1/2)  turns    dnom = { 1/4, k/phi^2 mod 1 }
 * with ladder_codec's depth 0.4 and range 0.25 turns, and r = phi^(-1/phi),
 * the substrate's self-deriving coefficient (ladder_codec used 0.743).
 * Traffic bytes set x by nibble: x = (n + 1/2) / 16, so a tick carries 7
 * bytes. Reading back takes the nearest level: an amplitude may wander
 * +-2.5% and a delay +-5.6 degrees and still read the same. The content is
 * the readout, not the float bits, so any tick that reads the same, a
 * library structure or a lattice ladder among them, carries the same bytes.
 */
#ifndef HDGL_CARRIER_H
#define HDGL_CARRIER_H

#include <stdbool.h>
#include <stdint.h>
#include "hdgl_library.h"

#define HDGL_WORD 7                       /* bytes a carrier tick holds */

extern bool hdgl_carrier;                 /* streams are carrier ticks: content = readout */

void  hdgl_carrier_tick(const uint8_t word[HDGL_WORD], uint8_t tick[HDGL_TICK_BYTES]);
/* readout: nearest level of each value; false if a value is outside every level */
bool  hdgl_carrier_read(const uint8_t tick[HDGL_TICK_BYTES], uint8_t word[HDGL_WORD]);
float hdgl_carrier_value(int slot, unsigned nibble);   /* slot 0..13, as stored in a tick */
static inline unsigned hdgl_nibble(const uint8_t word[HDGL_WORD], int slot) {
    return (word[slot >> 1] >> ((slot & 1) * 4)) & 15;
}

#endif
