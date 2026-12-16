/* pipe_auth.h - authentication for the hybrid pipe, from the tree's own keyed mix (ae4_mix) only. Libc and libm; nothing third party.
 *
 * Every datagram after the first carries a 12-byte tag, a keyed hash of the datagram under a SESSION key; a datagram whose tag does not verify is dropped
 * unread. The session key comes from the shared secret (PIPE_KEY) and two fresh random numbers, one from each end, exchanged in a hello (H, B) that is itself
 * tagged under the shared secret, so each end has shown the other it holds the secret, and nothing recorded in an earlier session verifies in this one.
 *
 * Measured, and the reason for TAG_OFF: the first 32 output bytes of ae4_mix (its first block) do NOT diffuse (byte 0 changes in 1 % of trials when one input bit
 * flips); bytes 32 and up do (every byte changes, each bit flips with probability 0.48 to 0.53 over 4,000 trials). So tags and keys are taken from byte 32 on.
 * What is NOT shown: that ae4_mix resists a determined forger. It has not been analysed as a MAC. See tri-emergent/NOTES.md. */
#ifndef PIPE_AUTH_H
#define PIPE_AUTH_H
#include "ae4.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define TAGB 12                         /* tag bytes: 96 bits */
#define KEYB 16                         /* session key bytes */
#define TAG_OFF 32                      /* use output bytes 32.. only (see above) */

static inline void pa_tag(const uint8_t *key, size_t klen, char label, const void *data, size_t n, uint8_t out[TAGB]) {
    uint8_t t[64]; ae4_mix(key, klen, &label, 1, data, n, t, 64); memcpy(out, t + TAG_OFF, TAGB);
}
static inline int pa_ok(const uint8_t *key, size_t klen, char label, const void *data, size_t n, const uint8_t *tag) {
    uint8_t w[TAGB]; pa_tag(key, klen, label, data, n, w); uint8_t d = 0; for (int i = 0; i < TAGB; i++) d |= (uint8_t)(w[i] ^ tag[i]); return d == 0;
}
/* the session key from the two hello numbers (8 bytes each) */
static inline void pa_session(const uint8_t *key, size_t klen, const uint8_t ns[8], const uint8_t nr[8], uint8_t out[KEYB]) {
    uint8_t nn[16], t[64]; memcpy(nn, ns, 8); memcpy(nn + 8, nr, 8); ae4_mix(key, klen, "S", 1, nn, 16, t, 64); memcpy(out, t + TAG_OFF, KEYB);
}
/* public ring seed: from the two hello numbers only, NOT the key. The ring is a synchroniser (it shows each end where the other is); it is not what hides anything,
 * so nothing about the key is placed on the wire through it. */
static inline void pa_public(const uint8_t ns[8], const uint8_t nr[8], uint8_t out[KEYB]) {
    uint8_t nn[16], t[64]; memcpy(nn, ns, 8); memcpy(nn + 8, nr, 8); ae4_mix("zh-pipe-public", 14, "P", 1, nn, 16, t, 64); memcpy(out, t + TAG_OFF, KEYB);
}
/* confidentiality: a keystream from the keyed mix, one block per frame, nonce = the frame's (number, ring step) trailer, unique per session key. Encrypt, then tag. */
static inline void pa_xor(const uint8_t *key, size_t klen, const uint8_t nonce[8], uint8_t *buf, size_t n) {
    static uint8_t ksb[TAG_OFF + 1600]; if (n > 1600) n = 1600; ae4_mix(key, klen, "k", 1, nonce, 8, ksb, TAG_OFF + n); for (size_t i = 0; i < n; i++) buf[i] ^= ksb[TAG_OFF + i];
}
static inline int pa_random(uint8_t *p, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); if (!f) return 0; size_t r = fread(p, 1, n, f); fclose(f); return r == n; }
#endif
