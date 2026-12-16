/*
 * test_dnssec.c - crypto-level correctness test for zh_dnssec.c.
 *
 * Before this test existed, nothing in this project had ever verified
 * that zh_dnssec.c's actual RSA/SHA-256 signature math is correct - the
 * only prior "verification" on record (see README-HOLE.md) was an strace
 * confirming a DO-bit flag reaches the wire, which proves the mechanism
 * is wired up, not that the cryptography behind it is right. A live
 * field test (the wander.science DNSSEC test page reporting "bad") later
 * caught a real bug - a stale hardcoded root trust anchor - that this
 * gap let through undetected. This test closes that gap: it generates a
 * real RSA-2048 keypair at runtime, builds a DNSKEY/RRSIG exactly as
 * RFC 4034 section 3.1.8.1 specifies the signed data, signs it for
 * real with OpenSSL, and drives zh_dnssec_verify_rrset()/
 * zh_dnssec_is_trust_anchor() through this project's own public API -
 * no mocking of the crypto itself.
 *
 * Covers:
 *   1. A correctly-signed RRset verifies (the "should validate" case).
 *   2. A single flipped signature byte is rejected (bogus, not silently
 *      accepted - the exact failure mode the stale-anchor bug produced:
 *      a forged signature passing through uncaught).
 *   3. An expired RRSIG is rejected even with an otherwise-valid signature.
 *   4. A DNSKEY with the wrong key tag is never used to validate a RRSIG
 *      that names a different tag.
 *   5. The DS-form trust-anchor override (ZH_DNSSEC_TA) now parses the
 *      format its own header has always documented ("keytag algo
 *      digesttype digest-hex") - this was a real, separate bug fixed
 *      alongside the stale-anchor fix (the code previously parsed this
 *      file as raw DNSKEY hex, which never matched its own doc comment).
 *   6. zh_dnssec_is_trust_anchor() correctly matches a DNSKEY that
 *      hashes to a configured anchor, and correctly rejects one that
 *      doesn't (wrong key tag) - exercising the exact DS-hash-reuse
 *      logic the built-in KSK-2017/KSK-2024 anchors also run through.
 */
#define _GNU_SOURCE
#include "zh_dnssec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>

static int g_fail = 0;

static void check(const char *what, int cond, const char *detail) {
    printf("[%s] %s%s%s\n", cond ? "PASS" : "FAIL", what,
           detail ? " - " : "", detail ? detail : "");
    if (!cond) g_fail = 1;
}

/* ---- RFC 4034 Appendix B key tag, reimplemented independently here so
 * this test doesn't rely on the library's own key_tag() (which is static
 * and not exported, and which this test is partly trying to exercise
 * indirectly anyway). */
static uint16_t key_tag(const uint8_t *rdata, size_t rdlen) {
    uint32_t ac = 0;
    for (size_t i = 0; i < rdlen; i++)
        ac += (i & 1) ? rdata[i] : ((uint32_t)rdata[i] << 8);
    ac += (ac >> 16) & 0xFFFF;
    return (uint16_t)(ac & 0xFFFF);
}

/* Canonical wire-form name: lowercased, length-prefixed labels, root
 * terminator - RFC 4034 section 6.2, same algorithm the library itself
 * uses (cname_build), reimplemented here independently for the same
 * reason as key_tag() above. */
static size_t wire_name(const char *dotted, uint8_t *out) {
    size_t len = 0;
    const char *p = dotted;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0) break;
        out[len++] = (uint8_t)llen;
        for (size_t i = 0; i < llen; i++) {
            char c = p[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            out[len++] = (uint8_t)c;
        }
        p += llen;
        if (*p == '.') p++;
    }
    out[len++] = 0x00;
    return len;
}

static void gen_rsa_dnskey(EVP_PKEY **pkey_out, uint8_t *rdata, size_t *rdlen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) != 1 ||
        EVP_PKEY_keygen(ctx, &pkey) != 1) {
        fprintf(stderr, "RSA keygen failed\n");
        exit(1);
    }
    EVP_PKEY_CTX_free(ctx);

    BIGNUM *n = NULL, *e = NULL;
    EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n);
    EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e);

    int elen = BN_num_bytes(e), nlen = BN_num_bytes(n);
    uint8_t ebuf[8], nbuf[512];
    BN_bn2bin(e, ebuf);
    BN_bn2bin(n, nbuf);

    size_t off = 0;
    rdata[off++] = 0x01; rdata[off++] = 0x01;   /* flags = 257 (SEP+ZONE) */
    rdata[off++] = 0x03;                          /* protocol = 3 */
    rdata[off++] = 8;                             /* algorithm = RSASHA256 */
    rdata[off++] = (uint8_t)elen;                 /* elen fits in 1 byte for e=65537 */
    memcpy(rdata + off, ebuf, (size_t)elen); off += (size_t)elen;
    memcpy(rdata + off, nbuf, (size_t)nlen); off += (size_t)nlen;
    *rdlen = off;

    BN_free(n); BN_free(e);
    *pkey_out = pkey;
}

int main(void) {
    /* ---- build a signer key and its DNSKEY rdata ---- */
    EVP_PKEY *pkey;
    uint8_t dnskey_rdata[600]; size_t dnskey_rdlen;
    gen_rsa_dnskey(&pkey, dnskey_rdata, &dnskey_rdlen);
    uint16_t tag = key_tag(dnskey_rdata, dnskey_rdlen);
    printf("(generated test RSA-2048 DNSKEY, key tag %u)\n", tag);

    zh_rr_t dnskey_rr = {0};
    strcpy(dnskey_rr.name, "example.test");
    dnskey_rr.type = 48; dnskey_rr.class = 1; dnskey_rr.ttl = 3600;
    dnskey_rr.rdata = dnskey_rdata; dnskey_rr.rdlen = (uint16_t)dnskey_rdlen;

    /* ---- build the RRset being signed: one A record ---- */
    uint8_t a_rdata[4] = {93, 184, 216, 34};
    zh_rr_t a_rr = {0};
    strcpy(a_rr.name, "www.example.test");
    a_rr.type = 1; a_rr.class = 1; a_rr.ttl = 3600;
    a_rr.rdata = a_rdata; a_rr.rdlen = sizeof(a_rdata);

    uint32_t now = (uint32_t)time(NULL);

    /* helper to build+sign an RRSIG over a_rr for a given validity window
     * and key tag (deliberately wrong on request, to test rejection) */
    uint8_t rrsig_rdata[700]; size_t rrsig_rdlen;
    #define BUILD_AND_SIGN(expire, incept, use_tag) do { \
        size_t off = 0; \
        rrsig_rdata[off++] = 0x00; rrsig_rdata[off++] = 0x01;      /* type covered = A */ \
        rrsig_rdata[off++] = 8;                                     /* algorithm */ \
        rrsig_rdata[off++] = 3;                                     /* labels: www.example.test has 3 real labels, and must match exactly - anything lower makes verify_rrset synthesize a wildcard owner name instead, which would not match what was actually signed below */ \
        uint32_t _ttl = 3600; \
        rrsig_rdata[off++] = (uint8_t)(_ttl>>24); rrsig_rdata[off++] = (uint8_t)(_ttl>>16); \
        rrsig_rdata[off++] = (uint8_t)(_ttl>>8);  rrsig_rdata[off++] = (uint8_t)_ttl; \
        uint32_t _exp = (expire), _inc = (incept); \
        rrsig_rdata[off++] = (uint8_t)(_exp>>24); rrsig_rdata[off++] = (uint8_t)(_exp>>16); \
        rrsig_rdata[off++] = (uint8_t)(_exp>>8);  rrsig_rdata[off++] = (uint8_t)_exp; \
        rrsig_rdata[off++] = (uint8_t)(_inc>>24); rrsig_rdata[off++] = (uint8_t)(_inc>>16); \
        rrsig_rdata[off++] = (uint8_t)(_inc>>8);  rrsig_rdata[off++] = (uint8_t)_inc; \
        uint16_t _kt = (use_tag); \
        rrsig_rdata[off++] = (uint8_t)(_kt>>8); rrsig_rdata[off++] = (uint8_t)_kt; \
        size_t signer_off = off; \
        off += wire_name("example.test", rrsig_rdata + off); \
        size_t sig_data_off = off; \
        /* signed_data = rdata[0..18) || signer_wire || owner_wire | type | class | ttl | rdlen | rdata */ \
        uint8_t signed_data[2048]; size_t sdlen = 0; \
        memcpy(signed_data + sdlen, rrsig_rdata, 18); sdlen += 18; \
        memcpy(signed_data + sdlen, rrsig_rdata + signer_off, sig_data_off - signer_off); sdlen += sig_data_off - signer_off; \
        sdlen += wire_name(a_rr.name, signed_data + sdlen); \
        signed_data[sdlen++] = 0x00; signed_data[sdlen++] = 0x01;   /* type A */ \
        signed_data[sdlen++] = 0x00; signed_data[sdlen++] = 0x01;   /* class IN */ \
        signed_data[sdlen++] = (uint8_t)(_ttl>>24); signed_data[sdlen++] = (uint8_t)(_ttl>>16); \
        signed_data[sdlen++] = (uint8_t)(_ttl>>8);  signed_data[sdlen++] = (uint8_t)_ttl; \
        signed_data[sdlen++] = (uint8_t)(a_rr.rdlen>>8); signed_data[sdlen++] = (uint8_t)a_rr.rdlen; \
        memcpy(signed_data + sdlen, a_rr.rdata, a_rr.rdlen); sdlen += a_rr.rdlen; \
        EVP_MD_CTX *sctx = EVP_MD_CTX_new(); \
        EVP_DigestSignInit(sctx, NULL, EVP_sha256(), NULL, pkey); \
        EVP_DigestSignUpdate(sctx, signed_data, sdlen); \
        size_t siglen = 0; \
        EVP_DigestSignFinal(sctx, NULL, &siglen); \
        EVP_DigestSignFinal(sctx, rrsig_rdata + off, &siglen); \
        EVP_MD_CTX_free(sctx); \
        rrsig_rdlen = off + siglen; \
    } while (0)

    /* ---- test 1: correctly-signed, currently-valid RRSIG verifies ---- */
    BUILD_AND_SIGN(now + 3600, now - 3600, tag);
    zh_rr_t rrsig_rr = {0};
    strcpy(rrsig_rr.name, "www.example.test");
    rrsig_rr.type = 46; rrsig_rr.class = 1; rrsig_rr.ttl = 3600;
    rrsig_rr.rdata = rrsig_rdata; rrsig_rr.rdlen = (uint16_t)rrsig_rdlen;

    int rc = zh_dnssec_verify_rrset(&rrsig_rr, &a_rr, 1, &dnskey_rr, 1);
    check("a correctly-signed RRset with a real RSA-2048/SHA-256 signature validates", rc == 1, NULL);

    /* ---- test 2: flip one signature byte -> must be rejected ---- */
    uint8_t good_rdata[700]; memcpy(good_rdata, rrsig_rdata, rrsig_rdlen);
    size_t good_rdlen = rrsig_rdlen;
    good_rdata[good_rdlen - 1] ^= 0xFF;   /* corrupt the last signature byte */
    zh_rr_t forged_rr = rrsig_rr;
    forged_rr.rdata = good_rdata; forged_rr.rdlen = (uint16_t)good_rdlen;
    rc = zh_dnssec_verify_rrset(&forged_rr, &a_rr, 1, &dnskey_rr, 1);
    check("a forged/corrupted signature is rejected, not silently accepted", rc == 0, NULL);

    /* ---- test 3: expired RRSIG, otherwise valid signature -> rejected ---- */
    BUILD_AND_SIGN(now - 3600, now - 7200, tag);
    zh_rr_t expired_rr = rrsig_rr;
    expired_rr.rdata = rrsig_rdata; expired_rr.rdlen = (uint16_t)rrsig_rdlen;
    rc = zh_dnssec_verify_rrset(&expired_rr, &a_rr, 1, &dnskey_rr, 1);
    check("an expired RRSIG is rejected even with a cryptographically valid signature", rc == 0, NULL);

    /* ---- test 4: RRSIG names a key tag that isn't in the key set ---- */
    BUILD_AND_SIGN(now + 3600, now - 3600, (uint16_t)(tag + 1));
    zh_rr_t wrongtag_rr = rrsig_rr;
    wrongtag_rr.rdata = rrsig_rdata; wrongtag_rr.rdlen = (uint16_t)rrsig_rdlen;
    rc = zh_dnssec_verify_rrset(&wrongtag_rr, &a_rr, 1, &dnskey_rr, 1);
    check("an RRSIG naming a key tag not present in the key set is never validated against the wrong key", rc == 0, NULL);

    /* ---- test 5/6: DS-form trust anchor override + is_trust_anchor ---- */
    /* digest = SHA256(root-owner-wire(0x00) || dnskey_rdata) - this is
     * exactly what ds_digest_matches() computes internally; replicated
     * here independently rather than calling into the library, so the
     * test doesn't just check the library against itself. */
    {
        /* The root name is represented as "" (empty string) throughout
         * this codebase, not "." - confirmed from zh_iter.c's parse_name(),
         * which leaves out[0]='\0' for the root zero-length label. Using
         * "." here would actually be wrong: cname_build(".") returns -1
         * (a dot with nothing before it looks like a zero-length label),
         * while cname_build("") correctly yields the single 0x00 root
         * wire byte. Matching the real internal convention matters since
         * this is exactly the owner name the live root DNSKEY RR carries
         * when zh_iter.c parses it off the wire. */
        strcpy(dnskey_rr.name, "");
        uint8_t root_owner[1] = {0x00};
        uint8_t digest[32]; unsigned int dlen = 0;
        EVP_MD_CTX *dctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(dctx, EVP_sha256(), NULL);
        EVP_DigestUpdate(dctx, root_owner, sizeof(root_owner));
        EVP_DigestUpdate(dctx, dnskey_rdata, dnskey_rdlen);
        EVP_DigestFinal_ex(dctx, digest, &dlen);
        EVP_MD_CTX_free(dctx);

        char hex[65]; for (unsigned i = 0; i < dlen; i++) sprintf(hex + i * 2, "%02x", digest[i]);
        hex[dlen * 2] = '\0';

        char path[] = "/tmp/zh_test_ta_XXXXXX";
        int fd = mkstemp(path);
        FILE *f = fdopen(fd, "w");
        fprintf(f, "%u 8 2 %s\n", tag, hex);
        fclose(f);

        setenv("ZH_DNSSEC_TA", path, 1);
        zh_dnssec_init();
        unlink(path);

        rc = zh_dnssec_is_trust_anchor(&dnskey_rr);
        check("ZH_DNSSEC_TA override parses its own documented \"keytag algo digesttype digest-hex\" DS-form "
              "(previously mis-parsed as raw DNSKEY hex) and matches the configured key",
              rc == 1, NULL);

        /* a DNSKEY whose key tag doesn't match the configured anchor must
         * not be accepted - flip the flags byte, which changes the tag. */
        uint8_t other_rdata[600]; memcpy(other_rdata, dnskey_rdata, dnskey_rdlen);
        other_rdata[1] ^= 0x01;   /* flags low byte flip -> different key tag */
        zh_rr_t other_rr = dnskey_rr;
        other_rr.rdata = other_rdata; other_rr.rdlen = (uint16_t)dnskey_rdlen;
        rc = zh_dnssec_is_trust_anchor(&other_rr);
        check("a DNSKEY that does not hash to the configured anchor is correctly rejected", rc == 0, NULL);
    }

    EVP_PKEY_free(pkey);

    printf(g_fail ? "\nSOME DNSSEC TESTS FAILED\n" : "\nAll DNSSEC tests passed.\n");
    return g_fail ? 1 : 0;
}
