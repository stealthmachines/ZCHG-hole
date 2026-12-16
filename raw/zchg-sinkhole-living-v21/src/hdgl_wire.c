/* hdgl_wire.c - see include/hdgl_wire.h */
#include "hdgl_wire.h"
#include <string.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

void hdgl_wire_init(hdgl_wire_t *w, const void *secret, size_t secret_len, uint64_t nonce) {
    memset(w, 0, sizeof(*w));
    uint8_t ikm[256];
    size_t n = secret_len < sizeof(ikm) - 8 ? secret_len : sizeof(ikm) - 8;
    memcpy(ikm, secret, n);
    for (int i = 0; i < 8; i++) ikm[n + i] = (uint8_t)(nonce >> (8 * i));
    hdgl_tafel_seed(&w->xi, ikm, n + 8);
}

/* The state a frame is sealed under: FIRE (the transmit step), keep Omega in
 * range, and ratchet the epoch every HDGL_WIRE_AIR_EVERY frames. */
static void step(hdgl_xi_t *xi, uint64_t index) {
    hdgl_fire_step(xi);
    hdgl_tafel_fold(xi);
    if (index > 0 && index % HDGL_WIRE_AIR_EVERY == 0) {
        hdgl_air_jump(xi);
        hdgl_tafel_fold(xi);
    }
}

static uint16_t hint_of(const hdgl_xi_t *xi) {
    return (uint16_t)(hdgl_omega_to_theta(xi) >> 48);
}

static void tag_of(const hdgl_xi_t *xi, const uint8_t *payload, uint8_t tag[8]) {
    uint8_t key[24];
    uint64_t v[3] = { xi->s, (uint64_t)xi->a, (uint64_t)xi->b };
    for (int k = 0; k < 3; k++)
        for (int i = 0; i < 8; i++) key[8 * k + i] = (uint8_t)(v[k] >> (8 * i));
    uint8_t mac[32]; unsigned int ml = 32;
    HMAC(EVP_sha256(), key, sizeof(key), payload, HDGL_WIRE_PAYLOAD, mac, &ml);
    memcpy(tag, mac, 8);
}

size_t hdgl_wire_seal(hdgl_wire_t *w, const uint8_t *data, size_t len, uint8_t out[HDGL_WIRE_FRAME]) {
    if (len > HDGL_WIRE_DATA_MAX) len = HDGL_WIRE_DATA_MAX;
    step(&w->xi, w->index);
    uint8_t *payload = out + HDGL_WIRE_HEADER;
    memset(payload, 0, HDGL_WIRE_PAYLOAD);
    payload[0] = (uint8_t)len;
    if (len) memcpy(payload + 1, data, len);
    uint16_t h = hint_of(&w->xi);
    out[0] = (uint8_t)(h >> 8); out[1] = (uint8_t)h;
    tag_of(&w->xi, payload, out + 2);
    w->index++;
    return len;
}

static int matches(const hdgl_xi_t *xi, const uint8_t in[HDGL_WIRE_FRAME]) {
    uint16_t h = (uint16_t)((in[0] << 8) | in[1]);
    if (hint_of(xi) != h) return 0;
    uint8_t tag[8];
    tag_of(xi, in + HDGL_WIRE_HEADER, tag);
    return memcmp(tag, in + 2, 8) == 0;
}

static int deliver(hdgl_wire_t *w, const hdgl_xi_t *frame_state, uint64_t frame_index,
                   const uint8_t in[HDGL_WIRE_FRAME], uint8_t *data) {
    /* remember this frame's state for a later backward sweep */
    int slot = (int)(frame_index % HDGL_WIRE_SWEEP);
    if (w->hist_n < HDGL_WIRE_SWEEP) w->hist_n++;
    w->hist[slot] = *frame_state;
    w->hist_index[slot] = frame_index;
    w->xi = *frame_state;
    w->index = frame_index + 1;
    const uint8_t *payload = in + HDGL_WIRE_HEADER;
    int len = payload[0] <= HDGL_WIRE_DATA_MAX ? payload[0] : HDGL_WIRE_DATA_MAX;
    memcpy(data, payload + 1, (size_t)len);
    return len;
}

int hdgl_wire_open(hdgl_wire_t *w, const uint8_t in[HDGL_WIRE_FRAME], uint8_t *data) {
    /* the expected next state, then up to 16 states further on (frames lost) */
    hdgl_xi_t cand = w->xi;
    for (int k = 0; k <= HDGL_WIRE_SWEEP; k++) {
        step(&cand, w->index + (uint64_t)k);
        if (matches(&cand, in)) {
            if (k > 0) w->sweeps++;
            return deliver(w, &cand, w->index + (uint64_t)k, in, data);
        }
    }
    /* WATER: the last 16 states back. A frame that matches one of them was
     * already delivered (a repeat or a replay): recognise it, drop it, and
     * keep our place. */
    for (int i = 0; i < w->hist_n; i++)
        if (matches(&w->hist[i], in)) return -2;
    return -1;
}
