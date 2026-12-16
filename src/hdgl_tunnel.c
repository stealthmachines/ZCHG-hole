/* hdgl_tunnel.c - see include/hdgl_tunnel.h
 *
 * Note on warmup: before the ring has any history, hdgl_dict_ring_view()
 * reports dict_len == 0, so derive_prediction_k() predicts against the
 * ring's (zeroed) backing memory - this naturally costs the same as a
 * RAW frame (no special-casing needed). Real compression only starts
 * once enough matching traffic has actually passed through.
 */
#include "hdgl_tunnel.h"
#include <string.h>

int hdgl_tunnel_init(hdgl_tunnel_t *t,
                     const void *secret, size_t secret_len,
                     uint64_t session_nonce,
                     size_t ring_capacity_blocks) {
    memset(t, 0, sizeof(*t));
    hdgl_atom_lib_init(&t->lib);
    hdgl_atom_session_init(&t->atom_sess, secret, secret_len, session_nonce);
    if (hdgl_dict_ring_init(&t->ring, ring_capacity_blocks) != 0) return -1;
    t->next_symbol = 0;
    return 0;
}

void hdgl_tunnel_free(hdgl_tunnel_t *t) {
    hdgl_dict_ring_free(&t->ring);
}

size_t hdgl_tunnel_send(hdgl_tunnel_t *t,
                        const uint8_t plain[HDGL_BLOCK_SIZE],
                        uint8_t *out_buf, size_t out_cap,
                        size_t *out_atom_idx) {
    hdgl_dict_t dv = hdgl_dict_ring_view(&t->ring);
    size_t len = hdgl_delta_encode(&t->atom_sess, &t->lib, &dv, t->next_symbol,
                                   plain, out_buf, out_cap, out_atom_idx);
    if (len == 0) return 0;              /* caller's out_cap too small - nothing sent/updated */
    hdgl_dict_ring_append(&t->ring, plain);
    t->next_symbol++;
    return len;
}

int hdgl_tunnel_recv(hdgl_tunnel_t *t,
                     const uint8_t *in_buf, size_t in_len,
                     uint8_t plain_out[HDGL_BLOCK_SIZE]) {
    hdgl_dict_t dv = hdgl_dict_ring_view(&t->ring);
    int rc = hdgl_delta_decode(&t->atom_sess, &dv, t->next_symbol, in_buf, in_len, plain_out);
    if (rc != 0) return rc;              /* malformed/desynced - do NOT advance state */
    hdgl_dict_ring_append(&t->ring, plain_out);
    t->next_symbol++;
    return 0;
}

void hdgl_tunnel_rotate(hdgl_tunnel_t *t, const void *secret, size_t secret_len) {
    hdgl_atom_session_rotate(&t->atom_sess, secret, secret_len);
}

int hdgl_tunnel_recv_at(hdgl_tunnel_t *t, uint64_t symbol_index,
                        const uint8_t *in_buf, size_t in_len,
                        uint8_t plain_out[HDGL_BLOCK_SIZE],
                        uint64_t *out_resync_from) {
    if (symbol_index > t->next_symbol) {
        if (out_resync_from) *out_resync_from = t->next_symbol;
        return 1;                            /* gap - caller should request a resync */
    }
    if (symbol_index < t->next_symbol) return -1;   /* stale duplicate, drop */
    int rc = hdgl_tunnel_recv(t, in_buf, in_len, plain_out);
    return rc == 0 ? 0 : -1;
}

int hdgl_tunnel_send_resync(hdgl_tunnel_t *t, uint64_t from_symbol,
                            uint8_t *out_blocks, int max_blocks,
                            uint64_t *out_first_symbol) {
    uint64_t oldest = t->next_symbol > t->ring.filled_blocks ? t->next_symbol - t->ring.filled_blocks : 0;
    uint64_t start = from_symbol > oldest ? from_symbol : oldest;
    if (start >= t->next_symbol) return 0;   /* already caught up, or nothing of this age left */
    int n = 0;
    for (uint64_t s = start; s < t->next_symbol && n < max_blocks; s++, n++) {
        if (hdgl_dict_ring_get(&t->ring, t->next_symbol, s,
                               out_blocks + (size_t)n * HDGL_BLOCK_SIZE) != 0)
            break;                            /* aged out mid-scan - stop, caller retries later */
    }
    if (n > 0 && out_first_symbol) *out_first_symbol = start;
    return n;
}

int hdgl_tunnel_apply_resync(hdgl_tunnel_t *t, uint64_t first_symbol,
                             const uint8_t *blocks, int n_blocks) {
    if (first_symbol != t->next_symbol) return -1;   /* stale or misordered - ignore, safe */
    for (int i = 0; i < n_blocks; i++) {
        hdgl_dict_ring_append(&t->ring, blocks + (size_t)i * HDGL_BLOCK_SIZE);
        t->next_symbol++;
    }
    return 0;
}
