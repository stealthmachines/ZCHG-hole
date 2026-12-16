/*
 * hdgl_sha256.h - SHA-256 (FIPS 180-4), HMAC (RFC 2104) and HKDF (RFC 5869)
 * for the session key and selections of forum post 1271 #2 and #3. Written
 * out here; no outside library.
 */
#ifndef HDGL_SHA256_H
#define HDGL_SHA256_H

#include <stddef.h>
#include <stdint.h>

void hdgl_sha256(const void *data, size_t len, uint8_t out[32]);
void hdgl_hmac_sha256(const void *key, size_t klen, const void *data, size_t len, uint8_t out[32]);
void hdgl_hkdf_sha256(const void *salt, size_t slen, const void *ikm, size_t ilen,
                      const void *info, size_t nlen, uint8_t *out, size_t olen);

#endif
