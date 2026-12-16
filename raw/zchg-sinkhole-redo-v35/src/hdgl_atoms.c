/*
 * hdgl_atoms.c - see include/hdgl_atoms.h
 */
#include "hdgl_atoms.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "hdgl_phimix.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static const double PHI = 1.6180339887498949;

/* ---- gate evaluation, normalized phase u in [0,1) ---------------------- */

static double gate_eval(const hdgl_gate_t *g, double u) {
    switch (g->kind) {
    case HDGL_GATE_CANTOR: {
        double x = fmod(u / g->period_s, 1.0);
        if (x < 0) x += 1.0;
        for (int i = 0; i < g->depth; i++) {
            x *= 3.0;
            int digit = (int)floor(x);
            if (digit == 1) return 0.0;   /* middle third removed */
            x -= digit;
        }
        return 1.0;
    }
    case HDGL_GATE_TM: {
        long idx = (long)floor(u / g->period_s);
        int parity = __builtin_popcountl((unsigned long)idx) & 1;
        return parity ? -1.0 : 1.0;   /* bipolar */
    }
    case HDGL_GATE_NONE:
    default:
        return 1.0;
    }
}

static double am_eval(const hdgl_am_t *a, double u) {
    double y = 0.0, peak_b = 1.0;
    for (int k = 0; k < a->stages; k++) {
        y += pow(a->a, k) * cos(2.0 * M_PI * a->f0 * pow(a->b, k) * u);
    }
    /* Normalize against the worst-case peak (sum of a^k), cheap and
     * stable - exact peak-finding isn't worth it for a variance carrier. */
    double max_y = 0.0, ak = 1.0;
    for (int k = 0; k < a->stages; k++) { max_y += ak; ak *= a->a; }
    if (max_y < 1e-12) return 1.0;
    (void)peak_b;
    return 1.0 + 0.72 * y / max_y;
}

double hdgl_atom_eval(const hdgl_atom_lib_t *lib, size_t i, double u) {
    if (i >= lib->count) i = 0;
    const hdgl_atom_t *atom = &lib->atoms[i];
    double g = gate_eval(&atom->gate, u);
    double a = am_eval(&atom->am, u);
    double v = g * a;
    double av = fabs(v);
    if (av < 0.08) av = 0.08;   /* never a dead carrier */
    return av;
}

/* ---- library construction ----------------------------------------------
 * Mirrors static_mod_v6's build_builtin_wave_library: 5 gates x
 * (flat + 2 amplitudes x 2 ratios x 4 base freqs) AM atoms, skipping
 * near-degenerate (std ~ 0) combinations. We approximate "degenerate"
 * analytically instead of sampling: the (none, flat) atom is kept as
 * the explicit baseline; every gate x non-flat-AM combination is kept
 * (none of these built-in parameter choices collapse to flat for the
 * stage counts/frequencies used here). */

void hdgl_atom_lib_init(hdgl_atom_lib_t *lib) {
    lib->count = 0;

    hdgl_gate_t gates[5] = {
        { HDGL_GATE_NONE,   0.0,  0 },
        { HDGL_GATE_CANTOR, 0.50, 4 },
        { HDGL_GATE_CANTOR, 0.25, 5 },
        { HDGL_GATE_TM,     0.125, 0 },
        { HDGL_GATE_TM,     0.250, 0 },
    };
    const char *gate_names[5] = { "none", "C4-500ms", "C5-250ms", "TM-125ms", "TM-250ms" };

    /* AM atoms: flat, plus a x b x f0 grid */
    hdgl_am_t ams[1 + 2 * 2 * 4];
    char       am_names[1 + 2 * 2 * 4][32];
    int n_am = 0;
    ams[n_am] = (hdgl_am_t){ 0, 0, 0, 0 };          /* flat: a=0 -> am_eval==1 always */
    snprintf(am_names[n_am], sizeof(am_names[n_am]), "flat");
    n_am++;
    double a_vals[2] = { 0.5, 0.7 };
    double b_vals[2] = { PHI, 2.0 };
    double f_vals[4] = { 1.0, 2.0, 3.0, 5.0 };
    for (int ai = 0; ai < 2; ai++)
        for (int bi = 0; bi < 2; bi++)
            for (int fi = 0; fi < 4; fi++) {
                ams[n_am] = (hdgl_am_t){ a_vals[ai], b_vals[bi], f_vals[fi], 4 };
                snprintf(am_names[n_am], sizeof(am_names[n_am]),
                         "W%.1f/%.2f/%.0f", a_vals[ai], b_vals[bi], f_vals[fi]);
                n_am++;
            }

    for (int g = 0; g < 5; g++) {
        for (int m = 0; m < n_am; m++) {
            if (lib->count >= HDGL_ATOM_MAX) return;
            /* skip the fully-degenerate (none, flat) duplicate beyond the first */
            hdgl_atom_t *slot = &lib->atoms[lib->count];
            slot->gate = gates[g];
            slot->am   = ams[m];
            snprintf(slot->name, sizeof(slot->name), "%s|%s", gate_names[g], am_names[m]);
            lib->count++;
        }
    }
}

/* ---- key derivation (RFC 5869 shape) on the lattice's own phi-mix -------- */

static void hmac_sha256(const void *key, size_t key_len,
                         const void *data, size_t data_len,
                         uint8_t out[32]) {
    hdgl_phimix(key, key_len, data, data_len, out, 32);
}

static void hkdf_extract(const void *salt, size_t salt_len,
                          const void *ikm, size_t ikm_len,
                          uint8_t prk[32]) {
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

static void hkdf_expand(const uint8_t prk[32],
                         const void *info, size_t info_len,
                         uint8_t *okm, size_t okm_len) {
    uint8_t t[32]; size_t t_len = 0;
    uint8_t buf[32 + 256 + 1]; /* info is short/fixed in this module */
    size_t written = 0;
    uint8_t counter = 1;
    while (written < okm_len) {
        size_t off = 0;
        memcpy(buf + off, t, t_len); off += t_len;
        memcpy(buf + off, info, info_len); off += info_len;
        buf[off] = counter; off += 1;
        hmac_sha256(prk, 32, buf, off, t);
        t_len = 32;
        size_t take = (okm_len - written < 32) ? (okm_len - written) : 32;
        memcpy(okm + written, t, take);
        written += take;
        counter++;
    }
}

static void derive_session_key(uint8_t out[HDGL_SESSION_KEY_LEN],
                                const void *secret, size_t secret_len,
                                uint64_t session_nonce, uint64_t rotation) {
    uint8_t salt[16];
    memcpy(salt, &session_nonce, 8);
    memcpy(salt + 8, &rotation, 8);

    uint8_t prk[32];
    hkdf_extract(salt, sizeof(salt), secret, secret_len, prk);

    static const char info[] = "hdgl-atom-select v1";
    hkdf_expand(prk, info, sizeof(info) - 1, out, HDGL_SESSION_KEY_LEN);
}

void hdgl_atom_session_init(hdgl_atom_session_t *sess,
                             const void *secret, size_t secret_len,
                             uint64_t session_nonce) {
    sess->session_nonce = session_nonce;
    sess->rotation = 0;
    derive_session_key(sess->key, secret, secret_len, session_nonce, sess->rotation);
}

void hdgl_atom_session_rotate(hdgl_atom_session_t *sess,
                               const void *secret, size_t secret_len) {
    sess->rotation++;
    derive_session_key(sess->key, secret, secret_len, sess->session_nonce, sess->rotation);
}

size_t hdgl_atom_for_symbol(const hdgl_atom_session_t *sess,
                            const hdgl_atom_lib_t *lib,
                            uint64_t symbol_index) {
    uint8_t digest[32];
    hmac_sha256(sess->key, HDGL_SESSION_KEY_LEN, &symbol_index, sizeof(symbol_index), digest);
    uint64_t v;
    memcpy(&v, digest, sizeof(v));
    return (size_t)(v % (uint64_t)lib->count);
}
