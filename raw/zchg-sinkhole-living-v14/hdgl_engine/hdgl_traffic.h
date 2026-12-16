/*
 * hdgl_traffic.h - the living analog library that real traffic grows.
 *
 * Traffic crosses as carrier ticks (hdgl_carrier.h). Both ends admit every
 * tick that crossed as new content, in epoch order, so their libraries stay
 * identical with nothing extra on the wire. Entries are matched by their
 * analog readout, never by their float bits:
 *   - a tick that reads the same as an entry crosses as its slot (3 B);
 *   - a tick that reads the same except on a few rungs crosses as the slot,
 *     a 14-bit rung mask and one level per moved rung. The receiver keeps
 *     the entry's analog values on the other rungs and sets the moved ones.
 * The library can be saved and loaded, so it improves across sessions; its
 * fold goes into the session genome64, so two ends with different histories
 * refuse each other.
 *
 * Mode 2 numbers (24 bits on the compact wire):
 *   0xxx..  a discovery number          10xx..  a point of the emergent lattice
 *   110x..  a traffic slot              1110..  a traffic slot + moved rungs
 *   11110000 + 7 B   a carrier word: the receiver synthesises the 14 analog values
 */
#ifndef HDGL_TRAFFIC_H
#define HDGL_TRAFFIC_H

#include <stdbool.h>
#include <stdint.h>
#include "hdgl_carrier.h"
#include "hdgl_library.h"

#define HDGL_TRAFFIC_CAP    (1u << 19)          /* slots; a ring, oldest replaced */
#define HDGL_TRAFFIC_EXACT  0xC00000u           /* 110 + 21-bit slot */
#define HDGL_TRAFFIC_NEAR   0xE00000u           /* 1110 + 20-bit slot */
#define HDGL_CARRIER_WORD   0xF00000u           /* exactly this, then 7 bytes */
#define HDGL_NEAR_RUNGS     8                   /* moved rungs worth sending as a near hit */
#define HDGL_FOLLOW         0xFFu               /* Mode 0 byte: the traffic slot after the last one (1 B) */
#define HDGL_NEWWORD        0xFEu               /* Mode 0 byte + 7 B: a new word's levels (8 B) */

typedef struct {
    uint32_t cap, count;                 /* count: ticks ever admitted */
    uint8_t  (*tick)[HDGL_TICK_BYTES];
    uint8_t  (*word)[HDGL_WORD];         /* each entry's readout */
    uint32_t hmask;
    uint32_t *exact;                     /* hash of the readout -> admission number + 1 */
    uint32_t *part[4];                   /* hash of each quarter of the readout -> admission + 1 */
} hdgl_traffic_t;

int      hdgl_traffic_init(hdgl_traffic_t *t);
void     hdgl_traffic_free(hdgl_traffic_t *t);
void     hdgl_traffic_admit(hdgl_traffic_t *t, const uint8_t tick[HDGL_TICK_BYTES]);
long     hdgl_traffic_find(const hdgl_traffic_t *t, const uint8_t word[HDGL_WORD]);
/* best recent slot reading the same on all but at most HDGL_NEAR_RUNGS rungs */
long     hdgl_traffic_near(const hdgl_traffic_t *t, const uint8_t word[HDGL_WORD], uint16_t *mask);
/* entry `slot` with the rungs in `mask` moved to the levels in `word` */
void     hdgl_traffic_moved(const hdgl_traffic_t *t, uint32_t slot, uint16_t mask, const uint8_t word[HDGL_WORD],
                            uint8_t out[HDGL_TICK_BYTES]);
int      hdgl_traffic_save(const hdgl_traffic_t *t, const char *path);
int      hdgl_traffic_load(hdgl_traffic_t *t, const char *path);   /* missing file: empty, 0 */
uint64_t hdgl_traffic_fold(const hdgl_traffic_t *t);

#endif
