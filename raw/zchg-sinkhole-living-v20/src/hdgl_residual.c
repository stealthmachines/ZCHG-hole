/* hdgl_residual.c - see include/hdgl_residual.h */
#include "hdgl_residual.h"
#include <string.h>

static size_t put_len(uint8_t *p, size_t v) {
    if (v < 128) { p[0] = (uint8_t)v; return 1; }
    p[0] = (uint8_t)(0x80 | (v >> 8)); p[1] = (uint8_t)v; return 2;
}

size_t hdgl_resid_encode(hdgl_tunnel_t *t, const uint8_t *data, size_t n, uint8_t *out, size_t out_cap) {
    size_t o = 0;
    for (size_t off = 0; off < n; ) {
        size_t take = n - off < HDGL_RESID_BLOCK_DATA ? n - off : HDGL_RESID_BLOCK_DATA;
        uint8_t block[HDGL_BLOCK_SIZE];
        memset(block, 0, sizeof(block));
        block[0] = (uint8_t)take;
        memcpy(block + 1, data + off, take);
        uint8_t rec[2 + HDGL_BLOCK_SIZE];
        size_t rl = hdgl_tunnel_send(t, block, rec, sizeof(rec), NULL);
        if (rl == 0 || o + 2 + rl > out_cap) return 0;
        o += put_len(out + o, rl);
        memcpy(out + o, rec, rl);
        o += rl;
        off += take;
    }
    return o;
}

/* One record at p (avail bytes): its total size incl. length prefix, 0 if
 * incomplete, -1 if malformed. */
static long record_size(const uint8_t *p, size_t avail, size_t *hdr, size_t *body) {
    if (avail < 1) return 0;
    if (p[0] < 128) { *hdr = 1; *body = p[0]; }
    else { if (avail < 2) return 0; *hdr = 2; *body = ((size_t)(p[0] & 0x7F) << 8) | p[1]; }
    if (*body == 0 || *body > 2 + HDGL_BLOCK_SIZE) return -1;
    return avail >= *hdr + *body ? (long)(*hdr + *body) : 0;
}

static long take_record(hdgl_tunnel_t *t, const uint8_t *rec, size_t len, uint8_t *out, size_t out_cap) {
    uint8_t block[HDGL_BLOCK_SIZE];
    if (hdgl_tunnel_recv(t, rec, len, block) != 0) return -1;
    size_t k = block[0];
    if (k > HDGL_RESID_BLOCK_DATA || k > out_cap) return -1;
    memcpy(out, block + 1, k);
    return (long)k;
}

long hdgl_resid_decode(hdgl_tunnel_t *t, hdgl_resid_dec_t *d, const uint8_t *in, size_t n,
                       uint8_t *out, size_t out_cap) {
    size_t o = 0, i = 0, hdr, body;
    /* finish a record left over from the previous frame */
    while (d->len > 0 && i < n) {
        size_t need;
        long rs = record_size(d->buf, d->len, &hdr, &body);
        if (rs < 0) return -1;
        if (rs > 0) need = 0;
        else if (d->len < 2 && d->buf[0] >= 128) need = 1;
        else if (d->len < 1) need = 1;
        else { size_t h = d->buf[0] < 128 ? 1 : 2; size_t b = d->buf[0] < 128 ? d->buf[0] : (((size_t)(d->buf[0] & 0x7F) << 8) | d->buf[1]); need = h + b - d->len; }
        size_t c = need < n - i ? need : n - i;
        memcpy(d->buf + d->len, in + i, c); d->len += c; i += c;
        rs = record_size(d->buf, d->len, &hdr, &body);
        if (rs < 0) return -1;
        if (rs > 0) {
            long k = take_record(t, d->buf + hdr, body, out + o, out_cap - o);
            if (k < 0) return -1;
            o += (size_t)k; d->len = 0;
        }
    }
    while (i < n) {
        long rs = record_size(in + i, n - i, &hdr, &body);
        if (rs < 0) return -1;
        if (rs == 0) {                                   /* cut by the frame boundary: keep it */
            memcpy(d->buf, in + i, n - i); d->len = n - i;
            break;
        }
        long k = take_record(t, in + i + hdr, body, out + o, out_cap - o);
        if (k < 0) return -1;
        o += (size_t)k; i += (size_t)rs;
    }
    return (long)o;
}
