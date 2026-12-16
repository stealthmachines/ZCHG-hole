/*
 * zh_iter.h - Phase 1 iterative resolver: root hints -> TLD -> authoritative,
 * with 0x20 case randomization and transaction-ID verification on every hop.
 *
 * This is a separate, additive path from zh_upstream_exchange() (which
 * forwards to configured upstreams). It has the SAME call shape - raw
 * client query bytes in, raw response bytes out - so it drops into the
 * existing forwarding call site behind a mode flag without touching that
 * code's own logic.
 *
 * Deferred to a later phase, NOT in this module:
 *   - qname minimization (full QNAME is sent at every hop for now)
 *   - prefetch / serve-stale (cache-layer features, not resolution-layer)
 *
 * Phase 2 added EDNS0 (sent on every hop when DNSSEC is requested; a
 * classic query is still sent otherwise), TCP fallback on truncation, and
 * zh_iterative_resolve_dnssec() - see zh_dnssec.h for what it does and does
 * not validate.
 */
#ifndef ZH_ITER_H
#define ZH_ITER_H

#include <stdint.h>
#include <stddef.h>

/* Resolve the question embedded in `q` (client's raw query bytes, qlen
 * bytes) by iterating from the built-in root hints. On success, writes a
 * full response packet (matching the client's original transaction ID and
 * question) to `out` and returns its length. Returns -1 on failure (no
 * answer obtainable within max hops/retries - caller should treat this the
 * same as an upstream exchange failure, e.g. SERVFAIL to the client). */
int zh_iterative_resolve(const uint8_t *q, size_t qlen, uint8_t *out, size_t cap);

/* Same as above, but starting from an injected server list instead of the
 * built-in root hints. Exposed only so tests can exercise the real
 * hop-following/anti-spoof logic against a local fake referral chain
 * instead of the actual internet root servers - zh_iterative_resolve()
 * itself always starts from the real hints in production. */
int zh_iterative_resolve_seeded(const char **start_servers, int n_start_servers,
                                const uint8_t *q, size_t qlen, uint8_t *out, size_t cap);

/* Same shape as zh_iterative_resolve(), but validates DNSSEC along the way
 * (root trust anchor -> DS -> DNSKEY -> RRSIG at every hop, NSEC/NSEC3
 * denial of existence for NXDOMAIN/NODATA). *dnssec_ad is set to 1 only
 * when the answer was cryptographically proven end to end (the caller may
 * then set the AD bit); *dnssec_bogus is set to 1 when DNSSEC material
 * was present somewhere in the chain but failed to validate (the caller
 * should treat this as SERVFAIL when the client had CD=0, regardless of
 * dnssec_ad, which will be 0 in that case anyway). Neither flag implies
 * the other is meaningful when the overall call returns -1. */
int zh_iterative_resolve_dnssec(const uint8_t *q, size_t qlen, uint8_t *out, size_t cap,
                                int *dnssec_ad, int *dnssec_bogus);

#endif
