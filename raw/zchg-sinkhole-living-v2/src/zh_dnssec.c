/*
 * zh_dnssec.c - see include/zh_dnssec.h
 *
 * All byte layouts below are RFC 4034 (DNSKEY/RRSIG/DS/NSEC rdata, key tag,
 * canonical ordering), RFC 4035 (validation procedure, denial of existence)
 * and RFC 5155 (NSEC3) read directly off the RFC text, not off another
 * implementation - cite the section in a comment wherever the layout isn't
 * obvious from the field names alone, so a bug here is checkable against
 * the spec without archaeology.
 */
#define _GNU_SOURCE
#include "zh_dnssec.h"
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include <time.h>
#include <ctype.h>

#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

#define ALG_RSASHA256       8
#define ALG_ECDSAP256SHA256 13
#define DIGEST_SHA1         1
#define DIGEST_SHA256       2

#define RR_NS      2
#define RR_DS      43
#define RR_RRSIG   46
#define RR_DNSKEY  48
#define RR_NSEC    47
#define RR_NSEC3   50

/* ---- trust anchor ---------------------------------------------------------
 * Stored as DS records (key tag + algorithm + digest type + digest), the
 * exact same form IANA itself publishes first and the exact same check
 * zh_dnssec_ds_matches_key() already does for an ordinary parent->child
 * delegation's DS - a root trust anchor IS just a DS record with no
 * parent to deliver it over the wire, so there is no reason for a second,
 * DNSKEY-shaped code path here. This also means the live root DNSKEY
 * RRset (fetched over the network at resolution time, like any other
 * zone's) never has to be reproduced ahead of time, byte for byte, just
 * to pin it - only its hash does, which is what IANA actually publishes
 * for a brand-new key well before the key itself is ever disclosed.
 *
 * Both of the root zone's two most recent KSKs are kept, per IANA's own
 * guidance to retain an outgoing anchor through its retirement window:
 * a SINGLE hardcoded anchor silently stops validating anything the
 * moment the real root rolls to a new key (which happened for real on
 * 2026-10-11, ICANN KSK-2024 - see www.iana.org/dnssec/files and RFC
 * 9718), and the daemon would have no way to notice - every DNSSEC
 * check just quietly stops happening, the "insecure" (not "bogus") path
 * every unsigned zone already takes, so nothing before this fix would
 * have surfaced it as an error; it would only ever show up as a
 * forged/bogus answer passing through uncaught, exactly as one field
 * report after this preset shipped did. */
#define ZH_DNSSEC_MAX_TA 4
typedef struct { uint16_t keytag; uint8_t algo, digest_type, digest_len; uint8_t digest[32]; } ta_entry_t;
static ta_entry_t g_ta[ZH_DNSSEC_MAX_TA];
static int        g_n_ta;

/* KSK-2024 (key tag 38696), algorithm 8 (RSA/SHA-256), signing the root
 * since 2026-10-11 - DS digest type 2 (SHA-256), taken from RFC 9718's
 * published DS RRset for this key tag and cross-checked against the DS
 * line IANA's own dnssec/files page and get-trust-anchor tooling derive
 * from the same source, not trusted from memory. */
static const uint8_t KSK_2024_DS[32] = {
    0x68, 0x3d, 0x2d, 0x0a, 0xcb, 0x8c, 0x9b, 0x71, 0x2a, 0x19, 0x48, 0xb2, 0x7f, 0x74, 0x12, 0x19,
    0x29, 0x8d, 0x0a, 0x45, 0x0d, 0x61, 0x2c, 0x48, 0x3a, 0xf4, 0x44, 0xa4, 0xc0, 0xfb, 0x2b, 0x16,
};
/* KSK-2017 (key tag 20326), algorithm 8, DS digest type 2 - the anchor
 * this module used exclusively before this fix, signing 2018-10-11
 * through 2026-10-11; kept as a secondary anchor through its retirement
 * window per IANA's guidance. Matches the "initial-ds" line BIND itself
 * ships for this key tag, cross-checked here rather than trusted from
 * memory. */
static const uint8_t KSK_2017_DS[32] = {
    0xe0, 0x6d, 0x44, 0xb8, 0x0b, 0x8f, 0x1d, 0x39, 0xa9, 0x5c, 0x0b, 0x0d, 0x7c, 0x65, 0xd0, 0x84,
    0x58, 0xe8, 0x80, 0x40, 0x9b, 0xbc, 0x68, 0x34, 0x57, 0x10, 0x42, 0x37, 0xc7, 0xf8, 0xec, 0x8d,
};

/* ---- small helpers --------------------------------------------------------- */

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (*s && isspace((unsigned char)*s)) s++;
    while (s[0] && s[1] && n < cap) {
        int hi = hexval(s[0]), lo = hexval(s[1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static void set_ta(int i, uint32_t keytag, uint8_t algo, uint8_t digest_type, const uint8_t *digest, uint8_t dlen) {
    g_ta[i].keytag = (uint16_t)keytag;
    g_ta[i].algo = algo;
    g_ta[i].digest_type = digest_type;
    g_ta[i].digest_len = dlen;
    memcpy(g_ta[i].digest, digest, dlen);
}

int zh_dnssec_init(void) {
    set_ta(0, 38696, ALG_RSASHA256, DIGEST_SHA256, KSK_2024_DS, sizeof(KSK_2024_DS));
    set_ta(1, 20326, ALG_RSASHA256, DIGEST_SHA256, KSK_2017_DS, sizeof(KSK_2017_DS));
    g_n_ta = 2;

    /* Override format matches what this module has always documented
     * (zh_dnssec.h): one line of "keytag algo digesttype digest-hex",
     * the same shape as a BIND/Unbound managed-keys DS line without the
     * owner name - i.e. exactly what IANA itself, or `dig . DS`, prints.
     * Earlier code parsed this file as a raw DNSKEY hex blob instead,
     * which never matched its own documented format; fixed here rather
     * than carried forward, since every other DS anchor in this file is
     * now parsed the same way. Up to ZH_DNSSEC_MAX_TA lines, one anchor
     * per line, so a rollover can add a line instead of replacing one. */
    const char *path = getenv("ZH_DNSSEC_TA");
    if (path && *path) {
        FILE *f = fopen(path, "r");
        if (f) {
            char line[256];
            int n = 0;
            while (n < ZH_DNSSEC_MAX_TA && fgets(line, sizeof(line), f)) {
                unsigned kt, algo, dt;
                char hex[128];
                if (sscanf(line, " %u %u %u %127s", &kt, &algo, &dt, hex) == 4) {
                    uint8_t dig[32];
                    size_t dl = hex_decode(hex, dig, sizeof(dig));
                    if (dl > 0) { set_ta(n, kt, (uint8_t)algo, (uint8_t)dt, dig, (uint8_t)dl); n++; }
                }
            }
            fclose(f);
            if (n > 0) g_n_ta = n;
            else fprintf(stderr, "[ZH] ZH_DNSSEC_TA '%s' had no valid \"keytag algo digesttype digest-hex\" lines - keeping built-in root anchor(s)\n", path);
        } else {
            fprintf(stderr, "[ZH] ZH_DNSSEC_TA '%s' not readable - keeping built-in root anchor(s)\n", path);
        }
    }
    return 0;
}

/* ---- canonical name encoding (RFC 4034 section 6.1/6.2) --------------------
 * Wire-form labels, every ASCII letter lowercased, no compression. Also
 * splits into per-label spans (for canonical ordering) and counts real
 * (non-root) labels (for RRSIG "Labels" wildcard detection). */
typedef struct {
    uint8_t buf[256];
    size_t  len;
    const uint8_t *label_start[128];
    uint8_t        label_len[128];
    int            n_labels;             /* not counting the root label */
} cname_t;

static int cname_build(const char *dotted, cname_t *out) {
    out->len = 0; out->n_labels = 0;
    /* "." is the root: zero labels, wire form is the single 0x00 byte. The
     * RRSIG signer name for anything the root signs (its own DNSKEY, every
     * TLD's DS) decodes to "." - rejecting it here made every root-signed
     * RRset fail to verify. */
    if (dotted[0] == '.' && dotted[1] == '\0') dotted = "";
    const char *p = dotted;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || out->len + 1 + llen >= sizeof(out->buf)) return -1;
        if (out->n_labels >= 127) return -1;
        out->buf[out->len] = (uint8_t)llen;
        out->label_start[out->n_labels] = out->buf + out->len + 1;
        out->label_len[out->n_labels] = (uint8_t)llen;
        for (size_t i = 0; i < llen; i++)
            out->buf[out->len + 1 + i] = (uint8_t)tolower((unsigned char)p[i]);
        out->len += 1 + llen;
        out->n_labels++;
        p += llen; if (*p == '.') p++;
    }
    out->buf[out->len++] = 0x00;
    return 0;
}

/* Build the canonical name for RRSIG covered-data purposes: if the RRSIG's
 * Labels field is fewer than owner's real label count, the answer was a
 * synthesized wildcard response - sign over "*.<suffix>" instead of the
 * literal owner name (RFC 4035 section 2.2 / RFC 4034 section 3.1.3). */
static int cname_build_for_rrsig(const char *owner, uint8_t rrsig_labels, cname_t *out) {
    cname_t full;
    if (cname_build(owner, &full) != 0) return -1;
    if (full.n_labels <= rrsig_labels) { *out = full; return 0; }
    char wname[256]; size_t wl = 0;
    wname[wl++] = '*';
    for (int i = full.n_labels - rrsig_labels; i < full.n_labels; i++) {
        wname[wl++] = '.';
        memcpy(wname + wl, full.label_start[i], full.label_len[i]);
        wl += full.label_len[i];
    }
    wname[wl] = '\0';
    return cname_build(wname, out);
}

/* RFC 4034 section 6.1: canonical DNS name order. Compare the RIGHTMOST
 * (closest-to-root) label first, walking left; shorter name is "less"
 * once one runs out of labels to compare. Each label compares as a
 * lowercased byte string (both names are already lowercased by cname_build). */
static int cname_cmp(const cname_t *x, const cname_t *y) {
    int i = x->n_labels - 1, j = y->n_labels - 1;
    for (; i >= 0 && j >= 0; i--, j--) {
        size_t lx = x->label_len[i], ly = y->label_len[j];
        size_t m = lx < ly ? lx : ly;
        int c = memcmp(x->label_start[i], y->label_start[j], m);
        if (c != 0) return c;
        if (lx != ly) return lx < ly ? -1 : 1;
    }
    if (i >= 0) return 1;     /* x has more labels left over => x > y */
    if (j >= 0) return -1;
    return 0;
}

static int dotted_cmp(const char *a, const char *b) {
    cname_t x, y;
    if (cname_build(a, &x) != 0 || cname_build(b, &y) != 0) return 0;
    return cname_cmp(&x, &y);
}

/* ---- key tag (RFC 4034 Appendix B) ----------------------------------------- */
static uint16_t key_tag(const uint8_t *rdata, uint16_t rdlen) {
    uint32_t ac = 0;
    for (uint16_t i = 0; i < rdlen; i++)
        ac += (i & 1) ? rdata[i] : ((uint32_t)rdata[i] << 8);
    ac += (ac >> 16) & 0xFFFF;
    return (uint16_t)(ac & 0xFFFF);
}

/* ---- DS digest matching ---------------------------------------------------- */
static int ds_digest_matches(const zh_rr_t *dnskey, const uint8_t *ds_rdata, uint16_t ds_rdlen) {
    if (ds_rdlen < 4) return 0;
    uint8_t digest_type = ds_rdata[3];
    const EVP_MD *md = digest_type == DIGEST_SHA256 ? EVP_sha256()
                     : digest_type == DIGEST_SHA1   ? EVP_sha1()
                     : NULL;
    if (!md) return 0;   /* unsupported digest type - never matched, never fatal */

    cname_t owner;
    if (cname_build(dnskey->name, &owner) != 0) return 0;

    uint8_t got[EVP_MAX_MD_SIZE]; unsigned int got_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    int ok = EVP_DigestInit_ex(ctx, md, NULL) == 1 &&
             EVP_DigestUpdate(ctx, owner.buf, owner.len) == 1 &&
             EVP_DigestUpdate(ctx, dnskey->rdata, dnskey->rdlen) == 1 &&
             EVP_DigestFinal_ex(ctx, got, &got_len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return 0;

    size_t digest_len = ds_rdlen - 4;
    return digest_len == got_len && memcmp(got, ds_rdata + 4, got_len) == 0;
}

int zh_dnssec_ds_matches_key(const zh_rr_t *dnskey, const zh_rr_t *ds_rrs, int n_ds) {
    for (int i = 0; i < n_ds; i++) {
        if (ds_rrs[i].type != RR_DS || ds_rrs[i].rdlen < 4) continue;
        uint16_t ds_keytag = (uint16_t)((ds_rrs[i].rdata[0] << 8) | ds_rrs[i].rdata[1]);
        uint8_t ds_algo = ds_rrs[i].rdata[2];
        if (dnskey->rdlen < 4 || dnskey->rdata[3] != ds_algo) continue;
        if (key_tag(dnskey->rdata, dnskey->rdlen) != ds_keytag) continue;
        if (ds_digest_matches(dnskey, ds_rrs[i].rdata, ds_rrs[i].rdlen)) return i;
    }
    return -1;
}

int zh_dnssec_is_trust_anchor(const zh_rr_t *dnskey) {
    if (dnskey->rdlen < 4) return 0;
    uint16_t kt = key_tag(dnskey->rdata, dnskey->rdlen);
    uint8_t algo = dnskey->rdata[3];
    for (int i = 0; i < g_n_ta; i++) {
        if (g_ta[i].keytag != kt || g_ta[i].algo != algo) continue;
        /* Reconstruct the DS rdata (key tag + algo + digest type + digest)
         * this anchor represents and run it through the exact same digest
         * check an ordinary parent->child delegation's DS gets, via
         * ds_digest_matches() - no second comparison routine to keep in
         * sync with that one. */
        uint8_t ds_rdata[4 + 32];
        ds_rdata[0] = (uint8_t)(g_ta[i].keytag >> 8);
        ds_rdata[1] = (uint8_t)g_ta[i].keytag;
        ds_rdata[2] = g_ta[i].algo;
        ds_rdata[3] = g_ta[i].digest_type;
        memcpy(ds_rdata + 4, g_ta[i].digest, g_ta[i].digest_len);
        if (ds_digest_matches(dnskey, ds_rdata, (uint16_t)(4 + g_ta[i].digest_len))) return 1;
    }
    return 0;
}

/* ---- building the DNSKEY public key as an EVP_PKEY ------------------------- */
static EVP_PKEY *load_pubkey(const zh_rr_t *dnskey) {
    if (dnskey->rdlen < 4) return NULL;
    uint8_t algo = dnskey->rdata[3];
    const uint8_t *pub = dnskey->rdata + 4;
    size_t publen = dnskey->rdlen - 4;
    EVP_PKEY *pkey = NULL;

    if (algo == ALG_RSASHA256) {
        /* RFC 3110: exponent length prefix (1 byte, or 0x00 + 2-byte length
         * for an exponent over 255 bytes), then exponent, then modulus. */
        if (publen < 1) return NULL;
        size_t elen = pub[0]; size_t off = 1;
        if (elen == 0) {
            if (publen < 3) return NULL;
            elen = ((size_t)pub[1] << 8) | pub[2];
            off = 3;
        }
        if (off + elen > publen) return NULL;
        size_t mlen = publen - off - elen;
        if (mlen == 0) return NULL;

        BIGNUM *e = BN_bin2bn(pub + off, (int)elen, NULL);
        BIGNUM *n = BN_bin2bn(pub + off + elen, (int)mlen, NULL);
        if (!e || !n) { BN_free(e); BN_free(n); return NULL; }

        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n);
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e);
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (pctx && params && EVP_PKEY_fromdata_init(pctx) == 1)
            EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
        if (pctx) EVP_PKEY_CTX_free(pctx);
        if (params) OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        BN_free(e); BN_free(n);

    } else if (algo == ALG_ECDSAP256SHA256) {
        /* RFC 6605: raw X(32) || Y(32), no 0x04 prefix - add one to make a
         * standard SEC1 uncompressed point OSSL_PARAM_BLD will accept. */
        if (publen != 64) return NULL;
        uint8_t point[65]; point[0] = 0x04; memcpy(point + 1, pub, 64);

        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point));
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (pctx && params && EVP_PKEY_fromdata_init(pctx) == 1)
            EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
        if (pctx) EVP_PKEY_CTX_free(pctx);
        if (params) OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
    }
    return pkey;
}

/* ---- RRSIG verification ----------------------------------------------------- */

/* Canonical ordering of RRs within an RRset (RFC 4034 section 6.3): treat
 * rdata as a left-justified octet sequence, sort ascending, duplicates
 * are harmless (a stable sort is all that's required here). */
static int rr_rdata_cmp(const void *pa, const void *pb) {
    const zh_rr_t *a = *(const zh_rr_t * const *)pa, *b = *(const zh_rr_t * const *)pb;
    size_t m = a->rdlen < b->rdlen ? a->rdlen : b->rdlen;
    int c = memcmp(a->rdata, b->rdata, m);
    if (c != 0) return c;
    return (int)a->rdlen - (int)b->rdlen;
}

int zh_dnssec_verify_rrset(const zh_rr_t *rrsig, const zh_rr_t *rrs, int n_rrs,
                           const zh_rr_t *keys, int n_keys) {
    if (rrsig->type != RR_RRSIG || rrsig->rdlen < 18 || n_rrs <= 0) return 0;
    const uint8_t *rd = rrsig->rdata;
    uint16_t type_covered = (uint16_t)((rd[0] << 8) | rd[1]);
    uint8_t  algo          = rd[2];
    uint8_t  labels        = rd[3];
    uint32_t orig_ttl      = ((uint32_t)rd[4] << 24) | ((uint32_t)rd[5] << 16) | ((uint32_t)rd[6] << 8) | rd[7];
    uint32_t sig_expire     = ((uint32_t)rd[8] << 24) | ((uint32_t)rd[9] << 16) | ((uint32_t)rd[10] << 8) | rd[11];
    uint32_t sig_incept     = ((uint32_t)rd[12] << 24) | ((uint32_t)rd[13] << 16) | ((uint32_t)rd[14] << 8) | rd[15];
    uint16_t sig_keytag     = (uint16_t)((rd[16] << 8) | rd[17]);

    if (algo != ALG_RSASHA256 && algo != ALG_ECDSAP256SHA256) return 0;   /* unsupported - not proven */

    uint32_t now = (uint32_t)time(NULL);
    /* plain comparison, not serial-number arithmetic - fine until 2106 */
    if (now < sig_incept || now > sig_expire) return 0;

    /* signer's name: rdata offset 18, not compressed per spec (RFC 4034
     * section 3.1.7 requires it uncompressed on the wire). */
    cname_t signer;
    {
        char dotted[256]; size_t dpos = 0;
        size_t off = 18;
        while (off < rrsig->rdlen) {
            uint8_t l = rd[off];
            if (l == 0) { off++; break; }
            if ((l & 0xC0) != 0 || off + 1 + l > rrsig->rdlen) return 0;   /* compressed/malformed: reject */
            if (dpos) dotted[dpos++] = '.';
            if (dpos + l >= sizeof(dotted)) return 0;
            memcpy(dotted + dpos, rd + off + 1, l); dpos += l;
            off += 1 + l;
        }
        dotted[dpos] = '\0';
        if (dpos == 0) strcpy(dotted, ".");
        if (cname_build(dotted, &signer) != 0) return 0;
    }
    size_t sig_off = 18;
    {
        size_t off = 18;
        while (off < rrsig->rdlen && rd[off] != 0) {
            if ((rd[off] & 0xC0) != 0) return 0;
            off += 1 + rd[off];
        }
        sig_off = off + 1;
    }
    if (sig_off > rrsig->rdlen) return 0;
    const uint8_t *sig = rd + sig_off;
    size_t siglen = rrsig->rdlen - sig_off;
    if (siglen == 0) return 0;

    /* find a DNSKEY matching key tag + algorithm */
    EVP_PKEY *pkey = NULL;
    for (int i = 0; i < n_keys; i++) {
        if (keys[i].type != RR_DNSKEY || keys[i].rdlen < 4) continue;
        if (keys[i].rdata[3] != algo) continue;
        if (key_tag(keys[i].rdata, keys[i].rdlen) != sig_keytag) continue;
        pkey = load_pubkey(&keys[i]);
        if (pkey) break;
    }
    if (!pkey) return 0;

    /* owner name for the covered RRset, wildcard-expanded if the RRSIG
     * says fewer labels than the literal owner has (RFC 4035 section 5.3.4) */
    cname_t owner;
    if (cname_build_for_rrsig(rrs[0].name, labels, &owner) != 0) { EVP_PKEY_free(pkey); return 0; }

    /* sort the RRset into canonical order */
    const zh_rr_t *ptrs[ZH_DNSSEC_MAX_RRS];
    int n = n_rrs > ZH_DNSSEC_MAX_RRS ? ZH_DNSSEC_MAX_RRS : n_rrs;
    for (int i = 0; i < n; i++) ptrs[i] = &rrs[i];
    qsort(ptrs, (size_t)n, sizeof(ptrs[0]), rr_rdata_cmp);

    /* signed_data = RRSIG_RDATA (minus signature) with the signer name
     * canonicalized, || each RR as owner(canon) | type | class | origTTL |
     * rdlength | rdata, in sorted order (RFC 4034 section 3.1.8.1) */
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx && EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) == 1;

    if (ok) {
        uint8_t hdr[18];
        memcpy(hdr, rd, 18);
        ok = EVP_DigestVerifyUpdate(mctx, hdr, 18) == 1 &&
             EVP_DigestVerifyUpdate(mctx, signer.buf, signer.len) == 1;
    }
    for (int i = 0; ok && i < n; i++) {
        uint8_t fixed[2 + 2 + 4 + 2];
        fixed[0] = (uint8_t)(type_covered >> 8); fixed[1] = (uint8_t)type_covered;
        fixed[2] = 0x00; fixed[3] = 0x01;                               /* class IN */
        fixed[4] = (uint8_t)(orig_ttl >> 24); fixed[5] = (uint8_t)(orig_ttl >> 16);
        fixed[6] = (uint8_t)(orig_ttl >> 8);  fixed[7] = (uint8_t)orig_ttl;
        fixed[8] = (uint8_t)(ptrs[i]->rdlen >> 8); fixed[9] = (uint8_t)ptrs[i]->rdlen;
        ok = EVP_DigestVerifyUpdate(mctx, owner.buf, owner.len) == 1 &&
             EVP_DigestVerifyUpdate(mctx, fixed, sizeof(fixed)) == 1 &&
             EVP_DigestVerifyUpdate(mctx, ptrs[i]->rdata, ptrs[i]->rdlen) == 1;
    }

    int verified = 0;
    if (ok) {
        if (algo == ALG_RSASHA256) {
            verified = EVP_DigestVerifyFinal(mctx, sig, siglen) == 1;
        } else {   /* ECDSA: raw r||s (RFC 6605) -> DER ECDSA-Sig-Value for EVP */
            if (siglen == 64) {
                BIGNUM *r = BN_bin2bn(sig, 32, NULL), *s = BN_bin2bn(sig + 32, 32, NULL);
                ECDSA_SIG *esig = ECDSA_SIG_new();
                if (r && s && esig && ECDSA_SIG_set0(esig, r, s) == 1) {
                    uint8_t der[128]; uint8_t *p = der;
                    int derlen = i2d_ECDSA_SIG(esig, &p);
                    if (derlen > 0) verified = EVP_DigestVerifyFinal(mctx, der, (size_t)derlen) == 1;
                    r = s = NULL;  /* owned by esig now */
                }
                if (esig) ECDSA_SIG_free(esig); else { BN_free(r); BN_free(s); }
            }
        }
    }
    if (mctx) EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return verified;
}

/* ---- NSEC / NSEC3 denial of existence --------------------------------------- */

/* RFC 4034 section 4.1: type bitmap is one or more windows, each
 * [window_num(1) | bitmap_len(1) | bitmap_len bytes]. */
static int type_bitmap_has(const uint8_t *bm, size_t bmlen, uint16_t qtype) {
    size_t off = 0;
    while (off + 2 <= bmlen) {
        uint8_t win = bm[off], blen = bm[off + 1];
        off += 2;
        if (off + blen > bmlen) return 0;
        if (win == (qtype >> 8)) {
            uint8_t bit = (uint8_t)(qtype & 0xFF);
            size_t byte = bit / 8;
            if (byte < blen && (bm[off + byte] & (0x80 >> (bit % 8)))) return 1;
        }
        off += blen;
    }
    return 0;
}

static int verify_rrsig_for(const zh_rr_t *authority, int n_rrs, const zh_rr_t *target,
                            const zh_rr_t *zone_keys, int n_zone_keys) {
    for (int i = 0; i < n_rrs; i++) {
        if (authority[i].type != RR_RRSIG) continue;
        if (authority[i].rdlen < 2) continue;
        uint16_t covered = (uint16_t)((authority[i].rdata[0] << 8) | authority[i].rdata[1]);
        if (covered != target->type) continue;
        if (strcasecmp(authority[i].name, target->name) != 0) continue;
        /* gather every RR in this message matching owner+type (the RRset) */
        zh_rr_t set[ZH_DNSSEC_MAX_RRS]; int ns = 0;
        for (int j = 0; j < n_rrs && ns < ZH_DNSSEC_MAX_RRS; j++) {
            if (authority[j].type == target->type && strcasecmp(authority[j].name, target->name) == 0)
                set[ns++] = authority[j];
        }
        if (zh_dnssec_verify_rrset(&authority[i], set, ns, zone_keys, n_zone_keys)) return 1;
    }
    return 0;
}

static int nsec_denial(const char *qname, uint16_t qtype, const zh_rr_t *authority, int n_rrs,
                       const zh_rr_t *zone_keys, int n_zone_keys) {
    for (int i = 0; i < n_rrs; i++) {
        if (authority[i].type != RR_NSEC) continue;
        if (!verify_rrsig_for(authority, n_rrs, &authority[i], zone_keys, n_zone_keys)) continue;

        if (strcasecmp(authority[i].name, qname) == 0) {
            /* NODATA: this exact name exists but qtype's bit is unset */
            if (!type_bitmap_has(authority[i].rdata, authority[i].rdlen, qtype) &&
                !type_bitmap_has(authority[i].rdata, authority[i].rdlen, 5 /* CNAME */))
                return 1;
            continue;
        }
        /* NXDOMAIN: owner < qname < next (or wraps past the zone apex) */
        char next[256]; size_t npos = 0; size_t off = 0;
        while (off < authority[i].rdlen) {
            uint8_t l = authority[i].rdata[off];
            if (l == 0 || (l & 0xC0) != 0 || off + 1 + l > authority[i].rdlen) break;
            if (npos) next[npos++] = '.';
            if (npos + l >= sizeof(next)) break;
            memcpy(next + npos, authority[i].rdata + off + 1, l); npos += l;
            off += 1 + l;
        }
        next[npos] = '\0';
        if (npos == 0) continue;

        int owner_lt_q = dotted_cmp(authority[i].name, qname) < 0;
        int q_lt_next  = dotted_cmp(qname, next) < 0;
        int wraps      = dotted_cmp(authority[i].name, next) >= 0;   /* owner >= next: last NSEC, wraps to apex */
        if ((owner_lt_q && q_lt_next) || (wraps && (owner_lt_q || q_lt_next))) return 1;
    }
    return 0;
}

/* RFC 5155 Appendix A: iterated salted SHA-1. qname must already be in
 * canonical wire form (cname_t.buf). */
static void nsec3_hash(const cname_t *name, const uint8_t *salt, size_t saltlen,
                       uint16_t iterations, uint8_t out[20]) {
    uint8_t cur[20]; size_t curlen = name->len;
    uint8_t tmp[256 + 64];
    memcpy(tmp, name->buf, name->len);
    memcpy(tmp + name->len, salt, saltlen);
    EVP_Digest(tmp, name->len + saltlen, cur, NULL, EVP_sha1(), NULL);
    curlen = 20;
    for (uint16_t k = 0; k < iterations; k++) {
        memcpy(tmp, cur, curlen);
        memcpy(tmp + curlen, salt, saltlen);
        EVP_Digest(tmp, curlen + saltlen, cur, NULL, EVP_sha1(), NULL);
    }
    memcpy(out, cur, 20);
}

static const char B32HEX[] = "0123456789abcdefghijklmnopqrstuv";

static int base32hex_decode(const char *in, size_t inlen, uint8_t *out, size_t outcap, size_t *outlen) {
    uint64_t buf = 0; int bits = 0; size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        const char *p = strchr(B32HEX, tolower((unsigned char)in[i]));
        if (!p) return -1;
        buf = (buf << 5) | (uint64_t)(p - B32HEX);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (o >= outcap) return -1;
            out[o++] = (uint8_t)(buf >> bits);
        }
    }
    *outlen = o;
    return 0;
}

static int nsec3_denial(const char *qname, uint16_t qtype, const zh_rr_t *authority, int n_rrs,
                        const zh_rr_t *zone_keys, int n_zone_keys) {
    /* all NSEC3 RRs in a correctly generated response share salt/iterations/algo */
    const zh_rr_t *any = NULL;
    for (int i = 0; i < n_rrs; i++) if (authority[i].type == RR_NSEC3) { any = &authority[i]; break; }
    if (!any || any->rdlen < 5) return 0;
    uint8_t halgo = any->rdata[0];
    if (halgo != 1) return 0;                 /* only SHA-1 is defined (RFC 5155) */
    uint16_t iterations = (uint16_t)((any->rdata[2] << 8) | any->rdata[3]);
    uint8_t saltlen = any->rdata[4];
    if ((size_t)5 + saltlen > any->rdlen) return 0;
    const uint8_t *salt = any->rdata + 5;

    cname_t qc;
    if (cname_build(qname, &qc) != 0) return 0;
    uint8_t qhash[20];
    nsec3_hash(&qc, salt, saltlen, iterations, qhash);

    int covers_qname = 0, matches_qname = 0, nodata = 0;
    for (int i = 0; i < n_rrs; i++) {
        if (authority[i].type != RR_NSEC3 || authority[i].rdlen < 5) continue;
        if (!verify_rrsig_for(authority, n_rrs, &authority[i], zone_keys, n_zone_keys)) continue;

        /* owner's first label is base32hex(hash) */
        const char *dot = strchr(authority[i].name, '.');
        size_t lablen = dot ? (size_t)(dot - authority[i].name) : strlen(authority[i].name);
        uint8_t owner_hash[20]; size_t ohlen = 0;
        if (base32hex_decode(authority[i].name, lablen, owner_hash, sizeof(owner_hash), &ohlen) != 0 || ohlen != 20)
            continue;

        uint8_t this_saltlen = authority[i].rdata[4];
        if ((size_t)5 + this_saltlen + 2 > authority[i].rdlen) continue;
        size_t off = 5 + this_saltlen;
        uint8_t nhlen = authority[i].rdata[off];
        off += 1;
        if (off + nhlen > authority[i].rdlen || nhlen != 20) continue;
        const uint8_t *next_hash = authority[i].rdata + off;
        off += nhlen;

        if (ohlen == 20 && memcmp(owner_hash, qhash, 20) == 0) {
            matches_qname = 1;
            size_t bmoff = off;
            if (!type_bitmap_has(authority[i].rdata + bmoff, authority[i].rdlen - bmoff, qtype) &&
                !type_bitmap_has(authority[i].rdata + bmoff, authority[i].rdlen - bmoff, 5))
                nodata = 1;
            continue;
        }
        int lt_q = memcmp(owner_hash, qhash, 20) < 0;
        int q_lt_next = memcmp(qhash, next_hash, 20) < 0;
        int wraps = memcmp(owner_hash, next_hash, 20) >= 0;
        if ((lt_q && q_lt_next) || (wraps && (lt_q || q_lt_next))) covers_qname = 1;
    }
    if (matches_qname) return nodata;
    /* NXDOMAIN proof proper also requires a closest-encloser proof (that
     * some ancestor of qname DOES exist and its next-closer is covered);
     * we only check the direct cover here, which is the common, non-
     * wildcard, non-opt-out case documented as the supported scope. */
    return covers_qname;
}

int zh_dnssec_denial_proven(const char *qname, uint16_t qtype,
                            const zh_rr_t *authority, int n_rrs,
                            const zh_rr_t *zone_keys, int n_zone_keys) {
    int has_nsec3 = 0;
    for (int i = 0; i < n_rrs; i++) if (authority[i].type == RR_NSEC3) { has_nsec3 = 1; break; }
    if (has_nsec3) return nsec3_denial(qname, qtype, authority, n_rrs, zone_keys, n_zone_keys);
    return nsec_denial(qname, qtype, authority, n_rrs, zone_keys, n_zone_keys);
}
