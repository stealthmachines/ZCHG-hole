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
 *
 * s is the Lucas epoch trace s(k+1) = s(k)^2 - 2 mod 2^61-1 from s(0) = 3,
 * which repeats every 60 epochs. So the first tick of every datagram is
 * never Mode 0: its (a, b) is the clock point (k div 60) mod 182, and with
 * s that places the datagram among 10920 epochs. Each later tick must
 * continue the chain (checked backwards with Yin^-1).
 */
#ifndef HDGL_STREAM_H
#define HDGL_STREAM_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include "hdgl_core.h"
#include "hdgl_library.h"

#define HDGL_BATCH        16
#define HDGL_ORBIT_N      182
#define HDGL_PERIOD_MAX   64
#define HDGL_RING         16384          /* > half a span: resend and pending rings */
#define HDGL_DATAGRAM_MAX (HDGL_BATCH * 72)

typedef struct {
    uint64_t cycle[HDGL_PERIOD_MAX];
    int      period;                    /* 60 */
    int64_t  span;                      /* period * 182 = 10920 */
    int32_t  points[HDGL_ORBIT_N][2];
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
    uint8_t  tick[HDGL_TICK_BYTES];
} hdgl_item_t;

typedef struct {
    const hdgl_library_t *lib;
    hdgl_clock_t clock;
    hdgl_table_t table;
    int64_t  k;
    uint64_t counts[3];                 /* by mode: lib, full, sparse */
} hdgl_encoder_t;

typedef void (*hdgl_emit_fn)(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]);

typedef struct {
    const hdgl_library_t *lib;
    hdgl_clock_t clock;
    hdgl_table_t table;
    int64_t  next_k, high_k;
    hdgl_item_t *pending;               /* HDGL_RING, by k mod ring; k = -1 empty */
    uint64_t rejected, applied;
    hdgl_emit_fn emit;
    void    *emit_ctx;
} hdgl_decoder_t;

void   hdgl_clock_init(hdgl_clock_t *c);
int    hdgl_clock_point_index(const hdgl_clock_t *c, int32_t a, int32_t b);
uint64_t hdgl_clock_s(const hdgl_clock_t *c, int64_t k);
void   hdgl_clock_point(const hdgl_clock_t *c, int64_t k, int32_t *a, int32_t *b);
/* epoch with this clock point and trace nearest `near`; false if neither is known */
bool   hdgl_clock_place(const hdgl_clock_t *c, int32_t a, int32_t b, uint64_t s, int64_t near, int64_t *k);

int    hdgl_encoder_init(hdgl_encoder_t *e, const hdgl_library_t *lib);
void   hdgl_encoder_free(hdgl_encoder_t *e);
void   hdgl_encode(hdgl_encoder_t *e, const uint8_t tick[HDGL_TICK_BYTES], hdgl_item_t *out);
size_t hdgl_pack_items(const hdgl_clock_t *c, const hdgl_item_t *items, size_t n, uint8_t *dg, size_t cap);

int    hdgl_decoder_init(hdgl_decoder_t *d, const hdgl_library_t *lib, hdgl_emit_fn emit, void *ctx);
void   hdgl_decoder_free(hdgl_decoder_t *d);
bool   hdgl_decode(hdgl_decoder_t *d, const uint8_t *dg, size_t len);   /* false: refused */
size_t hdgl_decoder_missing(const hdgl_decoder_t *d, int64_t *out, size_t max);

/* ---- UDP sessions. Control datagrams are 9 bytes or fewer: data never is.
 *   receiver -> sender:  'A' u64 next epoch | 'N' u64 epochs... | 'T' u64 from | 'D'
 *   sender -> receiver:  'F' u64 tick count (end of stream)                      */
typedef struct {
    uint64_t ticks, datagrams, wire_bytes, resent, withheld, counts[3];
    double   seconds;
} hdgl_tx_stats_t;

typedef struct {
    uint64_t ticks, rejected, asked;
    double   seconds;
} hdgl_rx_stats_t;

/* Next input tick into `tick`; return false at the end of the stream. */
typedef bool (*hdgl_source_fn)(void *ctx, uint8_t tick[HDGL_TICK_BYTES]);

/* Send a stream to `dest` over the (unconnected) UDP socket fd. withhold_every
 * > 0 skips every n-th datagram the first time (a loss test). 0 on success. */
int hdgl_tx_run(int fd, const struct sockaddr_in *dest, const hdgl_library_t *lib,
                hdgl_source_fn src, void *src_ctx, unsigned withhold_every, hdgl_tx_stats_t *st);
/* Receive one stream on the bound UDP socket fd. 0 on success. */
int hdgl_rx_run(int fd, const hdgl_library_t *lib, hdgl_emit_fn emit, void *emit_ctx, hdgl_rx_stats_t *st);

#endif
