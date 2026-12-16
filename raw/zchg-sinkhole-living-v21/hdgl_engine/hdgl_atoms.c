/* hdgl_atoms.c - see hdgl_atoms.h (forum post 1271 #2) */
#include "hdgl_atoms.h"
#include "hdgl_sha256.h"
#include <math.h>
#include <string.h>

#define PHI 1.6180339887498949

void hdgl_atom_lib_init(hdgl_atom_lib_t *lib) {
    static const hdgl_gate_t gates[5] = {
        { 0, 0, 0 }, { 1, 0.50, 4 }, { 1, 0.25, 5 }, { 2, 0.125, 0 }, { 2, 0.250, 0 } };
    hdgl_am_t ams[17];
    int n = 0;
    ams[n++] = (hdgl_am_t){ 0, 0, 0, 0 };                                   /* flat */
    const double as[2] = { 0.5, 0.7 }, bs[2] = { PHI, 2.0 }, fs[4] = { 1.0, 2.0, 3.0, 5.0 };
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 2; j++)
            for (int k = 0; k < 4; k++) ams[n++] = (hdgl_am_t){ as[i], bs[j], fs[k], 4 };
    lib->count = 0;
    for (int g = 0; g < 5; g++)
        for (int m = 0; m < 17; m++) lib->atom[lib->count++] = (hdgl_atom_t){ gates[g], ams[m] };
}

static double gate_eval(const hdgl_gate_t *g, double u) {
    if (g->kind == 1) {
        double x = fmod(u / g->period_s, 1.0);
        for (int i = 0; i < g->depth; i++) {
            x *= 3.0;
            double digit = floor(x);
            if (digit == 1.0) return 0.0;
            x -= digit;
        }
        return 1.0;
    }
    if (g->kind == 2) {
        uint64_t idx = (uint64_t)floor(u / g->period_s);
        return __builtin_popcountll(idx) & 1 ? -1.0 : 1.0;
    }
    return 1.0;
}

static double am_eval(const hdgl_am_t *a, double u) {
    if (a->stages == 0) return 1.0;
    double y = 0, max_y = 0;
    for (int k = 0; k < a->stages; k++) {
        y += pow(a->a, k) * cos(2.0 * M_PI * a->f0 * pow(a->b, k) * u);
        max_y += pow(a->a, k);
    }
    return 1.0 + 0.72 * y / max_y;
}

double hdgl_atom_eval(const hdgl_atom_lib_t *lib, size_t i, double u) {
    const hdgl_atom_t *t = &lib->atom[i % lib->count];
    double av = fabs(gate_eval(&t->gate, u) * am_eval(&t->am, u));
    return av < 0.08 ? 0.08 : av;                                          /* never a dead carrier */
}

static void derive(hdgl_atom_session_t *s, const void *secret, size_t len) {
    uint8_t salt[16];
    memcpy(salt, &s->nonce, 8); memcpy(salt + 8, &s->rotation, 8);
    static const char info[] = "hdgl-atom-select v1";
    hdgl_hkdf_sha256(salt, 16, secret, len, info, sizeof info - 1, s->key, 32);
}

void hdgl_atom_session_init(hdgl_atom_session_t *s, const void *secret, size_t len, uint64_t nonce) {
    s->nonce = nonce; s->rotation = 0;
    derive(s, secret, len);
}

void hdgl_atom_session_rotate(hdgl_atom_session_t *s, const void *secret, size_t len) {
    s->rotation++;
    derive(s, secret, len);
}

size_t hdgl_atom_for_symbol(const hdgl_atom_session_t *s, const hdgl_atom_lib_t *lib, uint64_t n) {
    uint8_t d[32];
    hdgl_hmac_sha256(s->key, 32, &n, 8, d);
    uint64_t v;
    memcpy(&v, d, 8);
    return (size_t)(v % lib->count);
}
