/*
 * hdgl_atoms.h - HDGL analog-over-digital carrier layer
 *
 * Library-first symbol encoding for the home<->public-host channel.
 * A sequence of library "atoms" (Cantor gate x Weierstrass AM, per
 * static_mod_v6) shapes the variance/timing of an otherwise ordinary
 * carrier. Which atom means which bit-pattern is re-derived per
 * session from LN_CLUSTER_SECRET via HKDF-SHA256 (RFC 5869), so the
 * mapping itself is never sent on the wire and never repeats across
 * sessions.
 *
 * This layer is independent of CH-0 (the zchg_frame_header_t.reserved
 * carrier between cluster peers, already authenticated via the
 * existing per-frame HMAC) - that one needs no new keying, it already
 * rides inside a signed frame.
 */
#ifndef HDGL_ATOMS_H
#define HDGL_ATOMS_H

#include <stdint.h>
#include <stddef.h>

/* ---- Wave atom library -------------------------------------------------
 * Each atom is gate(t) * am(t), evaluated on demand (no precomputed
 * waveform table - these are cheap closed-form evaluations, unlike the
 * exact-RC-ladder atoms, which need rational transfer-function
 * evaluation per candidate and are deferred to a later phase). */

typedef enum {
    HDGL_GATE_NONE   = 0,
    HDGL_GATE_CANTOR = 1,   /* ternary Cantor gate, period + depth */
    HDGL_GATE_TM     = 2    /* bipolar Thue-Morse parity gate, period */
} hdgl_gate_kind_t;

typedef struct {
    hdgl_gate_kind_t kind;
    double           period_s;   /* gate period, seconds */
    int              depth;      /* Cantor recursion depth (ignored for TM) */
} hdgl_gate_t;

typedef struct {
    double a;     /* Weierstrass amplitude ratio, 0 < a < 1 */
    double b;     /* Weierstrass frequency ratio, b > 1 (phi or 2.0) */
    double f0;    /* base frequency, Hz */
    int    stages;
} hdgl_am_t;

typedef struct {
    hdgl_gate_t gate;
    hdgl_am_t   am;
    char        name[32];   /* for logs only, never sent on the wire */
} hdgl_atom_t;

/* Fixed built-in table: 5 gates (none/Cantor x2/TM x2) x AM atoms
 * (flat + 2 amplitudes x 2 ratios x 4 base freqs = 17) = up to 85 slots;
 * degenerate (near-constant) combinations are skipped at init. */
#define HDGL_ATOM_MAX 128

typedef struct {
    hdgl_atom_t atoms[HDGL_ATOM_MAX];
    size_t      count;
} hdgl_atom_lib_t;

/* Build the fixed library (deterministic, same on every node - the
 * library itself is public; only the SELECTION mapping is secret). */
void hdgl_atom_lib_init(hdgl_atom_lib_t *lib);

/* Evaluate atom i's envelope at normalized phase u in [0,1). Returns a
 * value in [0.08, ~1.6] suitable as a variance/timing-jitter multiplier
 * (never exactly zero - a dead carrier is itself a signal). */
double hdgl_atom_eval(const hdgl_atom_lib_t *lib, size_t i, double u);

/* ---- Per-session atom keying --------------------------------------------
 * session_key = HKDF-SHA256(salt = session_nonce, ikm = cluster_secret,
 *                            info = "hdgl-atom-select v1", L = 32)
 * atom_for_symbol(n) = HMAC-SHA256(session_key, n) mod lib->count
 *
 * Re-derive session_key:
 *   - at the start of every new connection (fresh session_nonce), and
 *   - every ROTATE_SECONDS on a connection that outlives that window,
 *     by mixing in the current rotation counter as additional info.
 */
#define HDGL_SESSION_KEY_LEN   32
#define HDGL_ROTATE_SECONDS    600   /* fallback rotation for long-lived links */

typedef struct {
    uint8_t  key[HDGL_SESSION_KEY_LEN];
    uint64_t rotation;      /* increments every HDGL_ROTATE_SECONDS */
    uint64_t session_nonce;
} hdgl_atom_session_t;

/* secret/secret_len: LN_CLUSTER_SECRET. session_nonce: random, exchanged
 * (or implicit from the connection's own handshake) at session start. */
void hdgl_atom_session_init(hdgl_atom_session_t *sess,
                             const void *secret, size_t secret_len,
                             uint64_t session_nonce);

/* Call when HDGL_ROTATE_SECONDS has elapsed on a still-open session;
 * re-derives sess->key in place for the next rotation window. */
void hdgl_atom_session_rotate(hdgl_atom_session_t *sess,
                               const void *secret, size_t secret_len);

/* Map a monotonically increasing per-session symbol index to a library
 * atom index. Same sess + same n always yields the same atom on both
 * ends, with no handshake beyond sharing session_nonce. */
size_t hdgl_atom_for_symbol(const hdgl_atom_session_t *sess,
                            const hdgl_atom_lib_t *lib,
                            uint64_t symbol_index);

#endif /* HDGL_ATOMS_H */
