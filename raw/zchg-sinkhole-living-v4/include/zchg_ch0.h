/*
 * zchg_ch0.h - CH-0, the cluster-peer gossip carrier
 *
 * Every zchg_frame_t already carries a 32-bit header.reserved field that
 * rides inside the frame's own HMAC (zchg_hmac_sign_frame hashes the whole
 * header up to the hmac field itself) - so it's authenticated for free:
 * no new wire format, no new signing pass, no new field. CH-0 stamps that
 * field, on every outgoing signed frame, with the hdgl_atoms carrier index
 * for the next symbol in a single server-wide (not per-connection) keyed
 * sequence - the same per-symbol selection hdgl_tunnel.c uses for the
 * home<->public-host channel, reusing hdgl_atom_session_t and
 * hdgl_atom_for_symbol as-is rather than inventing a second scheme.
 *
 * Session context is fixed and shared cluster-wide rather than
 * per-connection: `reserved` belongs to the frame protocol as a whole,
 * not to any one peer socket, so there is exactly one CH-0 sequence per
 * node, counting every signed frame that node sends to any peer. This is
 * deliberately independent of the home<->public-host hdgl_tunnel_t
 * sessions (see hdgl_tunnel.h), which are per-connection and keyed off
 * their own (typically random) session_nonce; CH-0 uses the reserved
 * sentinel nonce UINT64_MAX, which no real per-connection handshake
 * value is expected to produce, so the two derivations never coincide.
 *
 * This header takes a plain uint32_t* for the field it stamps/reads
 * rather than a zchg_frame_t*, so it has no dependency on zchg_core.h
 * (which embeds a zchg_ch0_t and so depends on this header instead).
 */
#ifndef ZCHG_CH0_H
#define ZCHG_CH0_H

#include "hdgl_atoms.h"
#include "hdgl_tafel.h"

typedef struct {
    hdgl_atom_lib_t      lib;
    hdgl_atom_session_t  sess;
    hdgl_xi_t            xi;               /* Tafel P7: every frame is one FIRE of Xi */
    uint64_t             next_symbol;      /* monotonic, this node's outgoing frames only */
    size_t               last_rx_atom_idx; /* most recent zchg_ch0_read() result, for a
                                             * future timing/jitter consumer (see below) */
} zchg_ch0_t;

/* secret/secret_len: LN_CLUSTER_SECRET (same key material as HMAC signing;
 * a different HKDF info string inside hdgl_atom_session_init keeps this
 * derivation independent of the tunnel's own session keys). */
void zchg_ch0_init(zchg_ch0_t *ch0, const void *secret, size_t secret_len);

/* Tafel P7 unified carrier mapping: each outgoing frame FIREs the Xi
 * state, Omega -> (a+b, a), and the stamp is the psi atom index of the new
 * Omega (Q0.64 phase a*PHI_Q64 + b*UNIT_Q64 projected onto the 85 atoms).
 * Returns this node's next CH-0 carrier index and advances the sequence;
 * the caller assigns it directly (frame->header.reserved = (uint32_t)
 * zchg_ch0_stamp(...)) rather than being handed a pointer to write
 * through, since header.reserved sits at a misaligned offset inside the
 * packed zchg_frame_header_t and forming its address is best avoided.
 * Call before zchg_hmac_sign_frame() so the stamped value is covered by
 * the frame's signature. */
size_t zchg_ch0_stamp(zchg_ch0_t *ch0);

/* Reads back an already-HMAC-verified frame's CH-0 value, records it in
 * ch0->last_rx_atom_idx, and returns the atom pointer. The atom library
 * is public and identical on every node, so this needs no session state
 * and cannot desync: it is a cover/jitter value read out of an
 * authenticated field, not a stream the reader must stay in lockstep
 * with. Returns NULL only if ch0's library has no atoms (last_rx_atom_idx
 * is left unchanged in that case). Call only after zchg_hmac_verify_frame
 * has already succeeded for this frame - an unverified reserved field is
 * attacker-controlled noise, not a CH-0 value. */
const hdgl_atom_t *zchg_ch0_read(zchg_ch0_t *ch0, uint32_t reserved_field);

#endif /* ZCHG_CH0_H */
