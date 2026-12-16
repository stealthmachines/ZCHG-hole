/*
 * hdgl_stream.h - the shared-generator stream over raw UDP.
 *
 * Per tick (16 ticks to a datagram):
 *   Mode 0 LibHit    16 B  header only; (a, b) is one of the 182 unit-orbit
 *                          points, each holding one library structure in a
 *                          table both ends keep identically.
 *   Mode 2 Sparse    20 B  header + u32 discovery number; the structure
 *                          then takes the least recently used slot.
 *   Mode 1 Full7Rung 72 B  header + 14 float32: a novel waveform.
 *   Mode 3 Dual      20 B  header + two slot numbers: a novel waveform that
 *                          is the cascade of two of the 16 most recently
 *                          used structures (library_first.py's LP x HP).
 * The 14 floats and the u32 of Modes 2 and 3 are folded into s with a
 * golden-phase mix mod 2^61-1, so any single-bit change in them is refused
 * like a header change, at no extra wire cost.
 *
 * s is the Lucas epoch trace s(k+1) = s(k)^2 - 2 mod 2^61-1 from s(0) = 3,
 * which repeats every 60 epochs. So the first tick of every datagram is
 * never Mode 0: its (a, b) is the clock point (k div 60) mod 182, and with
 * s that places the datagram among 10920 epochs. The second tick is never
 * Mode 0 either: its point (k div 10920) mod 182 widens that to 1,987,440,
 * so up to 65,536 ticks can be in flight. Each later tick must continue the
 * chain; the first is also rewound with Yin^-1.
 *
 * Compact datagrams (mode 7 in the first header): after rt_codec's fixed
 * 64-bit packets, the trace and clock are carried once per datagram, not
 * once per tick. One 16 B header: (a, b) = clock point (k div 60) mod 182,
 * s = trace(k0) + a golden-phase mix of every byte after the header. Then
 * the slow hand (1 B), the tick count (1 B), 2 mode bits per tick (4 B),
 * and per tick: Mode 0 one slot byte, Mode 3 two slot bytes, Mode 2 a 3 B
 * discovery number, Mode 1 the 56 B. Any single-bit flip anywhere moves s
 * off the chain. The decoder takes either kind.
 */
#ifndef HDGL_STREAM_H
#define HDGL_STREAM_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include "hdgl_core.h"
#include "hdgl_library.h"
#include "hdgl_traffic.h"

#define HDGL_BATCH        16
#define HDGL_ORBIT_N      182
#define HDGL_PERIOD_MAX   64
#define HDGL_RING         65536          /* in flight: resend and pending rings */
#define HDGL_DATAGRAM_MAX (HDGL_BATCH * 72)

typedef struct {
    uint64_t cycle[HDGL_PERIOD_MAX];
    int      period;                    /* 60 */
    int64_t  span;                      /* period * 182 = 10920 */
    int32_t  points[HDGL_ORBIT_N][2];
    int16_t  point_hash[512];           /* (a, b) -> orbit index, -1 empty */
} hdgl_clock_t;

typedef struct {
    int32_t  slot[HDGL_ORBIT_N];        /* slot -> structure, -1 empty */
    int16_t  prev[HDGL_ORBIT_N], next[HDGL_ORBIT_N];
    int16_t  head, tail;                /* least / most recently used */
    int16_t *slot_of;                   /* structure -> slot, -1 */
} hdgl_table_t;

typedef struct {
    int64_t  k;
    uint8_t  mode;
    int32_t  a, b;
    uint32_t ref;
    uint64_t mask;                      /* near hit: which bytes of tick are the changed ones */
    uint8_t  tick[HDGL_TICK_BYTES];
} hdgl_item_t;

typedef struct {
    const hdgl_library_t *lib;
    hdgl_clock_t clock;
    hdgl_table_t table;
    int64_t  k;
    uint64_t counts[4];                 /* by mode: lib, full, sparse, dual */
    bool     compact;                   /* Mode 0 allowed on every tick */
    bool     learn;                     /* grow the traffic library */
    uint64_t learned[5];                /* traffic: same reading, moved rungs, a structure, new, follows */
    int64_t  last_slot;                 /* traffic slot of the tick before, -1 none */
    hdgl_traffic_t traffic;
} hdgl_encoder_t;

typedef void (*hdgl_emit_fn)(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]);

typedef struct {
    const hdgl_library_t *lib;
    hdgl_clock_t clock;
    hdgl_table_t table;
    int64_t  next_k, high_k;
    hdgl_item_t *pending;               /* HDGL_RING, by k mod ring; k = -1 empty */
    uint64_t rejected, applied;
    bool     learn;
    int64_t  last_slot;
    hdgl_traffic_t traffic;
    hdgl_emit_fn emit;
    void    *emit_ctx;
} hdgl_decoder_t;

void   hdgl_clock_init(hdgl_clock_t *c);
int    hdgl_clock_point_index(const hdgl_clock_t *c, int32_t a, int32_t b);
uint64_t hdgl_clock_s(const hdgl_clock_t *c, int64_t k);
void   hdgl_clock_point(const hdgl_clock_t *c, int64_t k, int32_t *a, int32_t *b);
/* A datagram's own epoch. Its first tick's clock point (k div 60) mod 182
 * and trace give k mod 10920; its second tick's point (k div 10920) mod 182
 * widens that to k mod 1,987,440. Nearest `near`; false if not known. */
bool   hdgl_clock_place2(const hdgl_clock_t *c, int32_t a0, int32_t b0, uint64_t s0, int32_t a1, int32_t b1,
                         int64_t near, int64_t *k);
/* epoch with this clock point and trace nearest `near`; false if neither is known */
bool   hdgl_clock_place(const hdgl_clock_t *c, int32_t a, int32_t b, uint64_t s, int64_t near, int64_t *k);

int    hdgl_encoder_init(hdgl_encoder_t *e, const hdgl_library_t *lib);
void   hdgl_encoder_free(hdgl_encoder_t *e);
void   hdgl_encode(hdgl_encoder_t *e, const uint8_t tick[HDGL_TICK_BYTES], hdgl_item_t *out);
/* Mode 3 (Dual): the cascade of two ladders, as both ends compute it. */
void   hdgl_cascade(const uint8_t ti[HDGL_TICK_BYTES], const uint8_t tj[HDGL_TICK_BYTES], uint8_t out[HDGL_TICK_BYTES]);
size_t hdgl_pack_items(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap);
size_t hdgl_pack_compact(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap);
extern bool hdgl_wire_compact;          /* senders: use compact datagrams */
extern bool hdgl_learn;                 /* both ends: grow a traffic library */
extern const char *hdgl_learn_path;     /* load it from / save it to this file */
/* genome64 of this end for this session: library, lattice and what it learned */
uint64_t hdgl_session_genome(const hdgl_library_t *lib, const hdgl_traffic_t *t);

int    hdgl_decoder_init(hdgl_decoder_t *d, const hdgl_library_t *lib, hdgl_emit_fn emit, void *ctx);
void   hdgl_decoder_free(hdgl_decoder_t *d);
bool   hdgl_decode(hdgl_decoder_t *d, const uint8_t *dg, size_t len);   /* false: refused */
size_t hdgl_decoder_missing(const hdgl_decoder_t *d, int64_t *out, size_t max);

/* ---- UDP sessions. Control datagrams are 9 bytes or fewer: data never is.
 *   receiver -> sender:  'A' u64 next epoch | 'N' u64 epochs... | 'T' u64 from | 'D'
 *   sender -> receiver:  'F' u64 tick count (end of stream)                      */
typedef struct {
    uint64_t ticks, datagrams, wire_bytes, resent, withheld, counts[4], syscalls;
    double   seconds, pace, rtt;          /* pace: where auto pacing ended; rtt: smoothed */
    const char *state;                    /* Kuramoto lifecycle state at the end */
    uint64_t learned[5];                  /* traffic: same reading, moved rungs, a structure, new, follows */
} hdgl_tx_stats_t;

typedef struct {
    uint64_t ticks, rejected, asked, syscalls;
    double   seconds;
} hdgl_rx_stats_t;

/* Next input tick into `tick`; return false at the end of the stream. */
typedef bool (*hdgl_source_fn)(void *ctx, uint8_t tick[HDGL_TICK_BYTES]);

/* Pacing: ticks a second the sender may put on the wire (0 = as fast as the
 * window allows, < 0 = find it from the losses). A link slower than the
 * sender loses whole bursts. */
extern double hdgl_tx_pace;

/* Send a stream to `dest` over the (unconnected) UDP socket fd. withhold_every
 * > 0 skips every n-th datagram the first time (a loss test). 0 on success. */
int hdgl_tx_run(int fd, const struct sockaddr_in *dest, const hdgl_library_t *lib,
                hdgl_source_fn src, void *src_ctx, unsigned withhold_every, hdgl_tx_stats_t *st);
/* Receive one stream on the bound UDP socket fd. 0 on success. */
int hdgl_rx_run(int fd, const hdgl_library_t *lib, hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st);
/* Same, behind NAT: until the stream starts, send 'H' to `hello` every
 * 50 ms so the router opens a path back and the sender learns our address. */
int hdgl_rx_run_hello(int fd, const struct sockaddr_in *hello, const hdgl_library_t *lib,
                      hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st);

#endif
