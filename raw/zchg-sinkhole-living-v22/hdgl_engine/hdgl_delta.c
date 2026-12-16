/* hdgl_delta.c - see hdgl_delta.h (forum post 1271 #3) */
#include "hdgl_delta.h"
#include "hdgl_sha256.h"
#include <stdlib.h>
#include <string.h>

int hdgl_dict_init(hdgl_dict_t *d, size_t cap) {
    d->buf = malloc(2 * cap);
    d->cap = cap; d->off = d->len = 0;
    return d->buf ? 0 : -1;
}
void hdgl_dict_free(hdgl_dict_t *d) { free(d->buf); d->buf = NULL; }

void hdgl_dict_append(hdgl_dict_t *d, const uint8_t *p, size_t n) {
    if (n >= d->cap) { memcpy(d->buf, p + n - d->cap, d->cap); d->off = 0; d->len = d->cap; return; }
    if (d->off + d->len + n > 2 * d->cap) {                 /* slide: keep the newest cap - n bytes */
        size_t keep = d->len + n > d->cap ? d->cap - n : d->len;
        memmove(d->buf, d->buf + d->off + d->len - keep, keep);
        d->off = 0; d->len = keep;
    }
    memcpy(d->buf + d->off + d->len, p, n);
    d->len += n;
    if (d->len > d->cap) { d->off += d->len - d->cap; d->len = d->cap; }
}

void hdgl_delta_predict(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n, uint8_t pred[HDGL_BLOCK_SIZE]) {
    uint8_t msg[12] = { 'p', 'r', 'e', 'd' }, dg[32];
    memcpy(msg + 4, &n, 8);                                 /* little-endian on this machine, as in the post */
    hdgl_hmac_sha256(s->key, 32, msg, sizeof msg, dg);
    if (d->len < HDGL_BLOCK_SIZE) { memset(pred, 0, HDGL_BLOCK_SIZE); if (d->len) memcpy(pred, d->buf + d->off, d->len); return; }
    uint64_t offset;
    memcpy(&offset, dg, 8);
    size_t max_start = d->len - HDGL_BLOCK_SIZE;
    size_t start = max_start ? (size_t)(offset % max_start) : 0;
    memcpy(pred, d->buf + d->off + start, HDGL_BLOCK_SIZE);
}

size_t hdgl_delta_encode(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n,
                         const uint8_t plain[HDGL_BLOCK_SIZE], uint8_t *out, size_t cap) {
    uint8_t pred[HDGL_BLOCK_SIZE], r[HDGL_BLOCK_SIZE];
    hdgl_delta_predict(s, d, n, pred);
    size_t nz = 0;
    for (int i = 0; i < HDGL_BLOCK_SIZE; i++) { r[i] = plain[i] ^ pred[i]; nz += r[i] != 0; }
    if (nz == 0) { if (cap < 1) return 0; out[0] = DELTA_FLAG_EXACT; return 1; }
    if (nz <= 127) {
        size_t len = 2 + 2 * nz;
        if (cap < len) return 0;
        out[0] = DELTA_FLAG_SPARSE; out[1] = (uint8_t)nz;
        size_t o = 2;
        for (int i = 0; i < HDGL_BLOCK_SIZE; i++) if (r[i]) { out[o++] = (uint8_t)i; out[o++] = r[i]; }
        return len;
    }
    if (cap < HDGL_DELTA_MAX) return 0;
    out[0] = DELTA_FLAG_RAW;
    memcpy(out + 1, r, HDGL_BLOCK_SIZE);
    return HDGL_DELTA_MAX;
}

int hdgl_delta_decode(const hdgl_atom_session_t *s, const hdgl_dict_t *d, uint64_t n,
                      const uint8_t *in, size_t len, uint8_t plain[HDGL_BLOCK_SIZE]) {
    uint8_t pred[HDGL_BLOCK_SIZE];
    if (len < 1) return -1;
    hdgl_delta_predict(s, d, n, pred);
    switch (in[0]) {
    case DELTA_FLAG_EXACT:
        if (len != 1) return -1;
        memcpy(plain, pred, HDGL_BLOCK_SIZE);
        return 0;
    case DELTA_FLAG_SPARSE:
        if (len < 2 || len != 2 + 2 * (size_t)in[1] || in[1] == 0 || in[1] > 127) return -1;
        memcpy(plain, pred, HDGL_BLOCK_SIZE);
        for (size_t i = 0; i < in[1]; i++) plain[in[2 + 2 * i]] ^= in[3 + 2 * i];
        return 0;
    case DELTA_FLAG_RAW:
        if (len != HDGL_DELTA_MAX) return -1;
        for (int i = 0; i < HDGL_BLOCK_SIZE; i++) plain[i] = pred[i] ^ in[1 + i];
        return 0;
    }
    return -1;
}

size_t hdgl_delta_frame_len(const uint8_t *p, size_t have) {
    if (have < 1) return 0;
    if (p[0] == DELTA_FLAG_EXACT) return 1;
    if (p[0] == DELTA_FLAG_RAW) return HDGL_DELTA_MAX;
    if (p[0] == DELTA_FLAG_SPARSE) return have < 2 ? 0 : 2 + 2 * (size_t)p[1];
    return (size_t)-1;                                       /* not a frame */
}
