/* zchg_ch0.c - see include/zchg_ch0.h */
#include "zchg_ch0.h"

#define ZCHG_CH0_NONCE ((uint64_t)~0ULL)   /* UINT64_MAX, reserved for CH-0 - see header */

void zchg_ch0_init(zchg_ch0_t *ch0, const void *secret, size_t secret_len) {
    hdgl_atom_lib_init(&ch0->lib);
    hdgl_atom_session_init(&ch0->sess, secret, secret_len, ZCHG_CH0_NONCE);
    ch0->next_symbol = 0;
}

size_t zchg_ch0_stamp(zchg_ch0_t *ch0) {
    return hdgl_atom_for_symbol(&ch0->sess, &ch0->lib, ch0->next_symbol++);
}

const hdgl_atom_t *zchg_ch0_read(zchg_ch0_t *ch0, uint32_t reserved_field) {
    if (ch0->lib.count == 0) return NULL;
    size_t idx = reserved_field % ch0->lib.count;
    ch0->last_rx_atom_idx = idx;
    return &ch0->lib.atoms[idx];
}
