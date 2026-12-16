/*
 * hdgl_tunnel.h - the composed home<->public-host transport session.
 *
 * Wires together:
 *   hdgl_atoms     - per-session HKDF-derived carrier/atom selection
 *   hdgl_dict_ring - causal shared dictionary, grown from real traffic
 *   hdgl_delta     - predictive residual encode/decode against it
 *
 * One hdgl_tunnel_t per direction-independent logical connection; call
 * hdgl_tunnel_send() on the sending end and hdgl_tunnel_recv() on the
 * receiving end with blocks in the same order - both sides' dictionaries
 * stay in sync purely from traffic already exchanged, no extra handshake
 * beyond the initial session_nonce.
 */
#ifndef HDGL_TUNNEL_H
#define HDGL_TUNNEL_H

#include "hdgl_atoms.h"
#include "hdgl_delta.h"
#include "hdgl_dict_ring.h"

typedef struct {
    hdgl_atom_lib_t     lib;
    hdgl_atom_session_t atom_sess;
    hdgl_dict_ring_t    ring;
    uint64_t            next_symbol;   /* monotonic block counter, both ends in lockstep */
} hdgl_tunnel_t;

/* ring_capacity_blocks: how much traffic history to keep as dictionary
 * (e.g. 4096 blocks * 256B = 1 MiB). secret/len: LN_CLUSTER_SECRET.
 * session_nonce: shared at connection start (e.g. from the TLS/handshake
 * layer underneath, or a random value sent once in the clear). */
int hdgl_tunnel_init(hdgl_tunnel_t *t,
                     const void *secret, size_t secret_len,
                     uint64_t session_nonce,
                     size_t ring_capacity_blocks);
void hdgl_tunnel_free(hdgl_tunnel_t *t);

/* Encode one HDGL_BLOCK_SIZE plaintext block. Writes the wire frame to
 * out_buf (out_cap must be >= 2 + HDGL_BLOCK_SIZE, the RAW worst case)
 * and returns its length, or 0 on failure. Also fills *out_atom_idx with
 * the carrier atom for this block (CH-0 / timing-jitter use - see the
 * daemon integration notes). Advances t->next_symbol and updates the
 * ring with plain. */
size_t hdgl_tunnel_send(hdgl_tunnel_t *t,
                        const uint8_t plain[HDGL_BLOCK_SIZE],
                        uint8_t *out_buf, size_t out_cap,
                        size_t *out_atom_idx);

/* Decode one wire frame. Advances t->next_symbol and updates the ring
 * with the recovered plaintext. Returns 0 on success, -1 on malformed
 * input (caller should treat this as a desync - see notes below). */
int hdgl_tunnel_recv(hdgl_tunnel_t *t,
                     const uint8_t *in_buf, size_t in_len,
                     uint8_t plain_out[HDGL_BLOCK_SIZE]);

/* Call when HDGL_ROTATE_SECONDS has elapsed on a still-open tunnel. */
void hdgl_tunnel_rotate(hdgl_tunnel_t *t, const void *secret, size_t secret_len);

/* ---- desync recovery -------------------------------------------------------
 * A dropped or corrupted frame used to stall the whole session: the
 * receiver's next_symbol (and thus its atom/prediction keying) falls
 * permanently behind the sender's the moment one frame goes missing,
 * and hdgl_tunnel_recv() has no way to tell "wrong bytes" apart from
 * "right bytes for a symbol index I'm not expecting yet". The transport
 * carrying these blocks (the authenticated outer frame - see the daemon
 * integration notes) already knows the true per-frame symbol index, so
 * it can detect the gap directly instead of inferring it from a failed
 * decode, and ask the sender - who still holds the missing plaintext in
 * its own ring - to simply resend it, rather than replaying or guessing.
 *
 * Call sequence on a gap: recv_at() returns 1 with *out_resync_from set
 * -> ask the peer (over the authenticated control path) for a resync
 * starting there -> peer calls send_resync() and ships the result back
 * -> apply_resync() -> retry the original frame via recv_at() again. */

/* Like hdgl_tunnel_recv(), but symbol_index is the index the OUTER
 * transport frame carries (authenticated there, not by this layer).
 * Returns 0 on success (matched t->next_symbol, decoded and advanced -
 * identical effect to hdgl_tunnel_recv), 1 if symbol_index is ahead of
 * t->next_symbol (a gap: nothing is touched, *out_resync_from is set to
 * t->next_symbol for use with hdgl_tunnel_send_resync), or -1 for
 * anything else (a stale duplicate behind t->next_symbol, or a decode
 * failure at the expected index - caller should just drop the frame). */
int hdgl_tunnel_recv_at(hdgl_tunnel_t *t, uint64_t symbol_index,
                        const uint8_t *in_buf, size_t in_len,
                        uint8_t plain_out[HDGL_BLOCK_SIZE],
                        uint64_t *out_resync_from);

/* Sender side: fills out_blocks (max_blocks * HDGL_BLOCK_SIZE bytes) with
 * whichever consecutive plaintext blocks starting at or after from_symbol
 * this tunnel's own ring still holds (older history may already have
 * aged out - this is best-effort, bounded by ring capacity, not a
 * guarantee). *out_first_symbol is set to the actual first symbol
 * returned. Returns the number of blocks filled, 0 if from_symbol is
 * already caught up to t->next_symbol. */
int hdgl_tunnel_send_resync(hdgl_tunnel_t *t, uint64_t from_symbol,
                            uint8_t *out_blocks, int max_blocks,
                            uint64_t *out_first_symbol);

/* Receiver side: applies a resync reply. Only takes effect if
 * first_symbol == t->next_symbol exactly (anything else is stale or
 * misordered and is safely ignored); appends each block and advances
 * next_symbol by n_blocks. Returns 0 on success, -1 if ignored. */
int hdgl_tunnel_apply_resync(hdgl_tunnel_t *t, uint64_t first_symbol,
                             const uint8_t *blocks, int n_blocks);

#endif
