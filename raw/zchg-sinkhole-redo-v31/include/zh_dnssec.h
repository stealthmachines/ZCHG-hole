/*
 * zh_dnssec.h - Phase 2: local DNSSEC validation (DS -> DNSKEY -> RRSIG chain
 * of trust, NSEC/NSEC3 denial of existence), built on OpenSSL primitives
 * already linked for HMAC elsewhere in this daemon.
 *
 * Scope, stated plainly rather than silently: validates RRSIG algorithm 8
 * (RSA/SHA-256) and 13 (ECDSA P-256/SHA-256) - the two algorithms the root
 * zone and the overwhelming majority of signed TLDs and second-level zones
 * use today. DS digest types 1 (SHA-1, deprecated but still seen) and 2
 * (SHA-256, current) are both checked; the DS is accepted if ANY listed
 * digest type we support matches. Denial of existence supports both NSEC
 * and NSEC3 (RFC 5155 hashed names) for the ordinary NXDOMAIN/NODATA case;
 * NSEC3 opt-out spans and wildcard-expansion denial proofs are NOT
 * implemented - a name that needs one of those falls back to "insecure"
 * rather than being wrongly marked authenticated.
 *
 * This module never calls the network itself - it is pure validation
 * logic over RRsets the caller (zh_iter.c, which already walks the
 * referral chain and is the only place with direct wire access to
 * DS/DNSKEY/RRSIG/NSEC*) has already fetched and parsed into zh_rr_t.
 * zh_iter.c decides WHEN to fetch what; this module decides whether what
 * was fetched proves anything.
 */
#ifndef ZH_DNSSEC_H
#define ZH_DNSSEC_H

#include <stdint.h>
#include <stddef.h>

#define ZH_DNSSEC_MAX_KEYS   8
#define ZH_DNSSEC_MAX_SIGS   8
#define ZH_DNSSEC_MAX_DS     8
#define ZH_DNSSEC_MAX_RRS    16

/* One resource record exactly as zh_iter.c's rr_t already carries it: name
 * already decoded, rdata as a pointer+length into the still-live message
 * buffer it came from (DNSSEC RRs never use compression inside rdata for
 * the types this module handles, so no re-walk is needed). */
typedef struct {
    char           name[256];
    uint16_t       type, class;
    uint32_t       ttl;
    const uint8_t *rdata;
    uint16_t       rdlen;
} zh_rr_t;

/* ---- trust anchor ---------------------------------------------------------
 * The root zone has no parent to hand it a DS record, so one (or more, to
 * span a KSK rollover's retirement window) is pinned directly, in DS form
 * (key tag + algorithm + digest type + digest) - the same hash-only form
 * IANA itself publishes first and well before a new key's raw DNSKEY
 * bytes are ever disclosed, and the same check already used for every
 * ordinary parent->child delegation's DS, so there is no second
 * comparison routine to keep in sync. Overridable so a rollover doesn't
 * require a rebuild: ZH_DNSSEC_TA=<path to a trust anchor file, one
 * "keytag algo digesttype digest(hex)" line per anchor>, same format as
 * a BIND/Unbound managed-keys DS line without the owner name. */
int zh_dnssec_init(void);

/* Verify that DNSKEY rr (rdata rdlen bytes) hashes to one of the DS
 * records in ds[] (n_ds of them, RR type 43). Returns the index into
 * ds[] that matched, or -1. Only digest types 1 and 2 are attempted;
 * a DS entry with another digest type is simply never matched (treated
 * as if it were not there - the caller must still require >=1 match
 * among the DS entries actually present for the chain to be secure). */
int zh_dnssec_ds_matches_key(const zh_rr_t *dnskey, const zh_rr_t *ds_rrs, int n_ds);

/* Is the root trust anchor itself (loaded at init) satisfied by this
 * DNSKEY? Same semantics as zh_dnssec_ds_matches_key but against the
 * built-in/overridden anchor instead of a parent zone's DS RRset. */
int zh_dnssec_is_trust_anchor(const zh_rr_t *dnskey);

/* Verify that one RRSIG (type 46) correctly covers the given RRset
 * (all same owner/type/class, n_rrs of them - canonical ordering is done
 * internally, caller need not pre-sort), using whichever record in
 * keys[] (type 48, n_keys of them) has the matching key tag and
 * algorithm. Checks signature validity AND the RRSIG's own inception/
 * expiration window against wall-clock time. Returns 1 if valid, 0 if
 * not (expired, bad signature, no matching key, unsupported algorithm -
 * all treated alike: "not proven", never distinguished to the wire). */
int zh_dnssec_verify_rrset(const zh_rr_t *rrsig, const zh_rr_t *rrs, int n_rrs,
                           const zh_rr_t *keys, int n_keys);

/* ---- denial of existence --------------------------------------------------
 * Does the NSEC/NSEC3 material in authority[] (n_rrs records, a mix of
 * NSEC/NSEC3/RRSIG is fine - this function picks out what it needs)
 * prove that qname/qtype does not exist (NXDOMAIN) or exists but has no
 * data of qtype (NODATA)? zone_keys/n_zone_keys is the already-validated
 * DNSKEY set for the enclosing zone (needed to verify the NSEC/NSEC3
 * RRSIGs themselves - an unsigned or wrongly-signed denial proves
 * nothing). Returns 1 if a complete proof was verified, 0 if not (caller
 * must then treat the answer as insecure, not as authenticated absence). */
int zh_dnssec_denial_proven(const char *qname, uint16_t qtype,
                            const zh_rr_t *authority, int n_rrs,
                            const zh_rr_t *zone_keys, int n_zone_keys);

#endif /* ZH_DNSSEC_H */
