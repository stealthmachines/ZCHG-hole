/* hdgl_delta.c - predictive residual encoder, 4 wire formats, picks the
 * cheapest per block: EXACT (perfect prediction), RUN (one contiguous
 * span differs - the common case for fixed-header/variable-field data
 * like DNS records or HTTP headers), SPARSE (scattered differing bytes),
 * RAW (fallback for high-entropy/uncorrelated content). */
#include "hdgl_delta.h"
#include <string.h>
#include "hdgl_phimix.h"

#define DELTA_FLAG_EXACT  0x00
#define DELTA_FLAG_SPARSE 0x01
#define DELTA_FLAG_RAW    0x02
#define DELTA_FLAG_RUN    0x03

static void derive_prediction_k(
    const hdgl_atom_session_t *sess,
    const hdgl_dict_t *dict,
    uint64_t symbol_index,
    uint8_t k,
    uint8_t pred[HDGL_BLOCK_SIZE]
) {
    uint8_t msg[13];
    memcpy(msg, "pred", 4);
    for (int i = 0; i < 8; i++) msg[4 + i] = (uint8_t)((symbol_index >> (8 * i)) & 0xFF);
    msg[12] = k;

    uint8_t digest[32];
    hdgl_phimix(sess->key, HDGL_SESSION_KEY_LEN, msg, sizeof(msg), digest, 32);

    uint64_t offset = 0;
    for (int i = 0; i < 8; i++) offset |= ((uint64_t)digest[i]) << (8 * i);

    size_t num_blocks = dict->dict_len / HDGL_BLOCK_SIZE;
    size_t start = (num_blocks > 0) ? (size_t)(offset % (uint64_t)num_blocks) * HDGL_BLOCK_SIZE : 0;
    memcpy(pred, dict->dict + start, HDGL_BLOCK_SIZE);
}

typedef struct {
    size_t  cost;
    uint8_t flag;
    size_t  non_zero;
    size_t  run_lo, run_len;
} encoding_choice_t;

static encoding_choice_t cheapest_encoding(const uint8_t residual[HDGL_BLOCK_SIZE]) {
    size_t non_zero = 0, lo = HDGL_BLOCK_SIZE, hi = 0;
    for (size_t i = 0; i < HDGL_BLOCK_SIZE; i++) {
        if (residual[i] != 0) {
            non_zero++;
            if (i < lo) lo = i;
            if (i > hi) hi = i;
        }
    }

    encoding_choice_t best;
    if (non_zero == 0) {
        best.cost = 2; best.flag = DELTA_FLAG_EXACT; best.non_zero = 0;
        best.run_lo = 0; best.run_len = 0;
        return best;
    }

    size_t run_len = hi - lo + 1;
    size_t cost_run    = 4 + run_len;
    size_t cost_sparse = (non_zero <= 255) ? (3 + 2 * non_zero) : (size_t)-1;
    size_t cost_raw    = 2 + HDGL_BLOCK_SIZE;

    best.cost = cost_raw; best.flag = DELTA_FLAG_RAW; best.non_zero = non_zero;
    best.run_lo = 0; best.run_len = 0;
    if (cost_run < best.cost) {
        best.cost = cost_run; best.flag = DELTA_FLAG_RUN;
        best.run_lo = lo; best.run_len = run_len;
    }
    if (cost_sparse < best.cost) {
        best.cost = cost_sparse; best.flag = DELTA_FLAG_SPARSE;
        best.run_lo = 0; best.run_len = 0;
    }
    return best;
}

size_t hdgl_delta_encode(
    const hdgl_atom_session_t *sess,
    const hdgl_atom_lib_t *lib,
    const hdgl_dict_t *dict,
    uint64_t symbol_index,
    const uint8_t plain[HDGL_BLOCK_SIZE],
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_atom_idx
) {
    if (out_atom_idx) *out_atom_idx = hdgl_atom_for_symbol(sess, lib, symbol_index);

    uint8_t best_residual[HDGL_BLOCK_SIZE];
    memset(best_residual, 0, sizeof(best_residual));
    encoding_choice_t best_choice; best_choice.cost = (size_t)-1; best_choice.flag = DELTA_FLAG_RAW;
    best_choice.non_zero = 0; best_choice.run_lo = 0; best_choice.run_len = 0;
    uint8_t best_k = 0;

    for (uint8_t k = 0; k < HDGL_DELTA_CANDIDATES; k++) {
        uint8_t pred[HDGL_BLOCK_SIZE], residual[HDGL_BLOCK_SIZE];
        derive_prediction_k(sess, dict, symbol_index, k, pred);
        for (size_t i = 0; i < HDGL_BLOCK_SIZE; i++) residual[i] = plain[i] ^ pred[i];

        encoding_choice_t choice = cheapest_encoding(residual);
        if (choice.cost < best_choice.cost) {
            best_choice = choice;
            best_k = k;
            memcpy(best_residual, residual, HDGL_BLOCK_SIZE);
            if (choice.cost <= 2) break;
        }
    }

    if (out_cap < best_choice.cost) return 0;

    switch (best_choice.flag) {
    case DELTA_FLAG_EXACT:
        out_buf[0] = DELTA_FLAG_EXACT;
        out_buf[1] = best_k;
        return 2;

    case DELTA_FLAG_RUN:
        out_buf[0] = DELTA_FLAG_RUN;
        out_buf[1] = best_k;
        out_buf[2] = (uint8_t)best_choice.run_lo;
        out_buf[3] = (uint8_t)(best_choice.run_len - 1);
        memcpy(out_buf + 4, best_residual + best_choice.run_lo, best_choice.run_len);
        return 4 + best_choice.run_len;

    case DELTA_FLAG_SPARSE: {
        out_buf[0] = DELTA_FLAG_SPARSE;
        out_buf[1] = best_k;
        out_buf[2] = (uint8_t)best_choice.non_zero;
        size_t pos = 3;
        for (size_t i = 0; i < HDGL_BLOCK_SIZE; i++) {
            if (best_residual[i] != 0) {
                out_buf[pos++] = (uint8_t)i;
                out_buf[pos++] = best_residual[i];
            }
        }
        return pos;
    }

    case DELTA_FLAG_RAW:
    default:
        out_buf[0] = DELTA_FLAG_RAW;
        out_buf[1] = best_k;
        memcpy(out_buf + 2, best_residual, HDGL_BLOCK_SIZE);
        return 2 + HDGL_BLOCK_SIZE;
    }
}

int hdgl_delta_decode(
    const hdgl_atom_session_t *sess,
    const hdgl_dict_t *dict,
    uint64_t symbol_index,
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t plain[HDGL_BLOCK_SIZE]
) {
    if (in_len < 2) return -1;

    uint8_t flag = in_buf[0];
    uint8_t k = in_buf[1];
    uint8_t pred[HDGL_BLOCK_SIZE];
    derive_prediction_k(sess, dict, symbol_index, k, pred);

    if (flag == DELTA_FLAG_EXACT) {
        memcpy(plain, pred, HDGL_BLOCK_SIZE);
        return 0;
    }

    if (flag == DELTA_FLAG_RUN) {
        if (in_len < 4) return -1;
        size_t start = in_buf[2];
        size_t len = (size_t)in_buf[3] + 1;
        if (start + len > HDGL_BLOCK_SIZE || in_len != 4 + len) return -1;
        memcpy(plain, pred, HDGL_BLOCK_SIZE);
        for (size_t i = 0; i < len; i++) plain[start + i] = pred[start + i] ^ in_buf[4 + i];
        return 0;
    }

    if (flag == DELTA_FLAG_SPARSE) {
        if (in_len < 3) return -1;
        size_t count = in_buf[2];
        if (in_len != 3 + (count * 2)) return -1;
        memcpy(plain, pred, HDGL_BLOCK_SIZE);
        for (size_t i = 0; i < count; i++) {
            uint8_t idx = in_buf[3 + (i * 2)];
            uint8_t val = in_buf[3 + (i * 2) + 1];
            plain[idx] ^= val;
        }
        return 0;
    }

    if (flag == DELTA_FLAG_RAW) {
        if (in_len != 2 + HDGL_BLOCK_SIZE) return -1;
        for (size_t i = 0; i < HDGL_BLOCK_SIZE; i++) plain[i] = pred[i] ^ in_buf[2 + i];
        return 0;
    }

    return -1;
}
