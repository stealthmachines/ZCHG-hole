/*
 * hdgl_residual.h - the predictive residual layer inside the Tafel wire.
 *
 * From the ZCHG Hole topic (t/1271 #3, "Why This Multiplies Effective
 * Metered Throughput"): both ends hold the same dictionary of past
 * traffic; for each block the sender sends only what the shared
 * prediction got wrong - EXACT (prediction right), SPARSE (a few bytes
 * differ) or RAW (incompressible) - with the best of 16 HMAC-chosen
 * candidates. This is hdgl_tunnel's codec (hdgl_delta + hdgl_dict_ring).
 *
 * Here it is packed into the stream the 256-byte Tafel frames carry:
 * each 256-byte block holds [len][up to 255 stream bytes], is coded to a
 * record, and records follow one another as [varint length][record],
 * crossing frame boundaries freely. A repeated block costs 2 bytes
 * instead of 256.
 */
#ifndef HDGL_RESIDUAL_H
#define HDGL_RESIDUAL_H

#include "hdgl_tunnel.h"
#include <stddef.h>
#include <stdint.h>

#define HDGL_RESID_BLOCK_DATA  255   /* stream bytes per 256-byte block */
#define HDGL_RESID_RECORD_MAX  (2 + 2 + HDGL_BLOCK_SIZE)   /* worst case for one block */

/* Code n stream bytes (any length) as records appended to out. Returns the
 * bytes written, or 0 if out_cap is too small (needs about n/255+1 records
 * of at most HDGL_RESID_RECORD_MAX). */
size_t hdgl_resid_encode(hdgl_tunnel_t *t, const uint8_t *data, size_t n, uint8_t *out, size_t out_cap);

typedef struct {
    uint8_t buf[HDGL_RESID_RECORD_MAX];   /* a record cut by a frame boundary */
    size_t  len;
} hdgl_resid_dec_t;

/* Feed bytes in arrival order. Decoded stream bytes go to out; returns how
 * many, or -1 on a malformed record. out_cap must be at least
 * ((n + d->len) / 2 + 1) * 255. */
long hdgl_resid_decode(hdgl_tunnel_t *t, hdgl_resid_dec_t *d, const uint8_t *in, size_t n,
                       uint8_t *out, size_t out_cap);

#endif
