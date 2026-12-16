/* hdgl_sha256.c - see hdgl_sha256.h */
#include "hdgl_sha256.h"
#include <string.h>

/* ---------------------------------------------------------------- SHA-256 */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
static const uint32_t H0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void compress(uint32_t h[8], const uint8_t b[64]) {
    uint32_t w[64], a, bb, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)b[4 * i] << 24 | (uint32_t)b[4 * i + 1] << 16 | (uint32_t)b[4 * i + 2] << 8 | b[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; bb = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

/* hash `data` continuing from state h, which has already absorbed `done` bytes (a multiple of 64) */
static void sha_from(uint32_t h[8], uint64_t done, const uint8_t *p, size_t len, uint8_t out[32]) {
    uint32_t s[8];
    memcpy(s, h, sizeof s);
    uint64_t total = done + len;
    while (len >= 64) { compress(s, p); p += 64; len -= 64; }
    uint8_t blk[128] = { 0 };
    memcpy(blk, p, len);
    blk[len] = 0x80;
    size_t n = len + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = total * 8;
    for (int i = 0; i < 8; i++) blk[n - 1 - i] = (uint8_t)(bits >> (8 * i));
    compress(s, blk);
    if (n == 128) compress(s, blk + 64);
    for (int i = 0; i < 8; i++) { out[4 * i] = (uint8_t)(s[i] >> 24); out[4 * i + 1] = (uint8_t)(s[i] >> 16);
                                  out[4 * i + 2] = (uint8_t)(s[i] >> 8); out[4 * i + 3] = (uint8_t)s[i]; }
}

void hdgl_sha256(const void *data, size_t len, uint8_t out[32]) { sha_from((uint32_t *)H0, 0, data, len, out); }

static void hmac_states(const void *key, size_t klen, uint32_t ih[8], uint32_t oh[8]) {
    uint8_t k[64] = { 0 }, pad[64];
    if (klen > 64) hdgl_sha256(key, klen, k); else memcpy(k, key, klen);
    memcpy(ih, H0, 32); memcpy(oh, H0, 32);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    compress(ih, pad);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    compress(oh, pad);
}
static void hmac_with(const uint32_t ih[8], const uint32_t oh[8], const void *data, size_t len, uint8_t out[32]) {
    uint8_t inner[32];
    sha_from((uint32_t *)ih, 64, data, len, inner);
    sha_from((uint32_t *)oh, 64, inner, 32, out);
}

void hdgl_hmac_sha256(const void *key, size_t klen, const void *data, size_t len, uint8_t out[32]) {
    uint32_t ih[8], oh[8];
    hmac_states(key, klen, ih, oh);
    hmac_with(ih, oh, data, len, out);
}

void hdgl_hkdf_sha256(const void *salt, size_t slen, const void *ikm, size_t ilen,
                      const void *info, size_t nlen, uint8_t *out, size_t olen) {
    uint8_t prk[32], t[32], buf[32 + 256 + 1];
    hdgl_hmac_sha256(salt, slen, ikm, ilen, prk);
    size_t done = 0, tl = 0;
    for (uint8_t c = 1; done < olen; c++) {
        size_t off = 0;
        memcpy(buf, t, tl); off = tl;
        memcpy(buf + off, info, nlen); off += nlen;
        buf[off++] = c;
        hdgl_hmac_sha256(prk, 32, buf, off, t);
        tl = 32;
        size_t take = olen - done < 32 ? olen - done : 32;
        memcpy(out + done, t, take);
        done += take;
    }
}

