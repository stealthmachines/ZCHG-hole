/* hdgl_phimix.c - see include/hdgl_phimix.h */
#include "hdgl_phimix.h"
#include <string.h>

#define P61 ((1ULL << 61) - 1ULL)
#define GOLDEN 0x9E3779B97F4A7C15ULL            /* floor(2^64 / phi) */

static inline uint64_t red61(__uint128_t x) {
    uint64_t r = (uint64_t)(x & P61) + (uint64_t)(x >> 61);
    r = (r & P61) + (r >> 61);
    return r >= P61 ? r - P61 : r;
}

typedef struct { uint64_t s, i; } mix_t;

static void absorb(mix_t *m, const uint8_t *p, size_t n) {
    for (size_t o = 0; o < n; o += 4) {
        uint32_t w = 0;
        memcpy(&w, p + o, n - o < 4 ? n - o : 4);
        m->i++;
        uint64_t coef = red61((__uint128_t)m->i * GOLDEN);
        if (!coef) coef = 1;
        uint64_t s = red61((__uint128_t)m->s + red61((__uint128_t)w * coef) + m->i);
        m->s = red61((__uint128_t)s * s + P61 - 2ULL);              /* one trace step */
    }
}

static void squeeze(mix_t *m, uint8_t *out, size_t olen) {
    for (size_t o = 0; o < olen; o += 7) {
        m->i++;
        m->s = red61((__uint128_t)m->s * m->s + P61 - 2ULL + m->i);
        for (size_t k = 0; k < 7 && o + k < olen; k++) out[o + k] = (uint8_t)(m->s >> (8 * k));
    }
}

static void begin(mix_t *m, const void *key, size_t klen) {
    m->s = 3; m->i = 0;                                              /* the Lucas seed */
    uint8_t len[8];
    for (int k = 0; k < 8; k++) len[k] = (uint8_t)((uint64_t)klen >> (8 * k));
    absorb(m, len, 8);
    absorb(m, key, klen);
}

static void end_len(mix_t *m, size_t dlen) {
    uint8_t len[8];
    for (int k = 0; k < 8; k++) len[k] = (uint8_t)((uint64_t)dlen >> (8 * k));
    absorb(m, len, 8);
}

void hdgl_phimix(const void *key, size_t klen, const void *data, size_t dlen, uint8_t *out, size_t olen) {
    mix_t m;
    begin(&m, key, klen);
    absorb(&m, data, dlen);
    end_len(&m, dlen);
    squeeze(&m, out, olen);
}

void hdgl_phimix2(const void *key, size_t klen, const void *d1, size_t l1, const void *d2, size_t l2,
                  uint8_t *out, size_t olen) {
    mix_t m;
    begin(&m, key, klen);
    absorb(&m, d1, l1);
    absorb(&m, d2, l2);
    end_len(&m, l1 + l2);
    squeeze(&m, out, olen);
}
