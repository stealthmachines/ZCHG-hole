/* hdgl_wave.c - see hdgl_wave.h */
#include "hdgl_wave.h"
#include "hdgl_sha256.h"
#include <math.h>
#include <string.h>

int hdgl_wave_init(hdgl_wave_t *w, const void *secret, size_t len, uint64_t nonce, int M, double max_cos) {
    if (M < 4 || M > HDGL_WAVE_MAXM) return -1;
    memset(w, 0, sizeof *w);
    hdgl_atom_lib_init(&w->lib);
    hdgl_atom_session_init(&w->sess, secret, len, nonce);
    w->M = M;
    float all[HDGL_ATOM_N][HDGL_WAVE_MAXM];
    double norm[HDGL_ATOM_N];
    for (size_t i = 0; i < w->lib.count; i++) {
        norm[i] = 0;
        for (int m = 0; m < M; m++) {
            all[i][m] = (float)hdgl_atom_eval(&w->lib, i, (m + 0.5) / M);
            norm[i] += (double)all[i][m] * all[i][m];
        }
    }
    /* distinguishable: no accepted atom within max_cos of it (shape and size alike) */
    for (size_t i = 0; i < w->lib.count; i++) {
        bool ok = true;
        for (int j = 0; j < w->distinct && ok; j++) {
            int a = w->alpha[j];
            double dot = 0, d2 = 0;
            for (int m = 0; m < M; m++) { dot += (double)all[i][m] * all[a][m]; double d = all[i][m] - all[a][m]; d2 += d * d; }
            if (dot / sqrt(norm[i] * norm[a]) > max_cos && d2 < 0.05 * M) ok = false;
        }
        if (ok) w->alpha[w->distinct++] = (int)i;
    }
    w->bits = 0;
    while ((1 << (w->bits + 1)) <= w->distinct) w->bits++;
    w->S = 1 << w->bits;
    for (int k = 0; k < w->S; k++) memcpy(w->T[k], all[w->alpha[k]], sizeof(float) * (size_t)M);
    return 0;
}

/* the shared carrier: white Gaussian, drawn from the session key, never sent */
static void carrier(const hdgl_wave_t *w, uint64_t n, double *c) {
    uint8_t msg[15] = { 'c', 'a', 'r', 'r', 'i', 'e', 'r' }, d[32];
    memcpy(msg + 7, &n, 8);
    hdgl_hmac_sha256(w->sess.key, 32, msg, sizeof msg, d);
    uint64_t s;
    memcpy(&s, d, 8);
    for (int m = 0; m < w->M; m += 2) {
        double u[2];
        for (int j = 0; j < 2; j++) {                            /* splitmix64 */
            uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            z ^= z >> 31;
            u[j] = ((double)(z >> 11) + 0.5) / 9007199254740992.0;
        }
        double r = sqrt(-2 * log(u[0]));
        c[m] = r * cos(2 * M_PI * u[1]);
        if (m + 1 < w->M) c[m + 1] = r * sin(2 * M_PI * u[1]);
    }
}

static unsigned shift(const hdgl_wave_t *w, uint64_t n) {
    return (unsigned)hdgl_atom_for_symbol(&w->sess, &w->lib, n);   /* the keyed selection of #2 */
}

void hdgl_wave_encode(const hdgl_wave_t *w, uint64_t n, unsigned v, int8_t *x) {
    double c[HDGL_WAVE_MAXM];
    carrier(w, n, c);
    int k = (int)((v + shift(w, n)) % (unsigned)w->S);
    for (int m = 0; m < w->M; m++) {
        double y = w->T[k][m] * c[m] * HDGL_WAVE_SCALE;
        long q = lround(y);
        x[m] = (int8_t)(q > 127 ? 127 : q < -127 ? -127 : q);
    }
}

unsigned hdgl_wave_decode(const hdgl_wave_t *w, uint64_t n, const int8_t *x, const bool *have) {
    double c[HDGL_WAVE_MAXM];
    carrier(w, n, c);
    int best = 0;
    double best_r = INFINITY;
    for (int k = 0; k < w->S; k++) {
        double r = 0;
        for (int m = 0; m < w->M; m++) {
            if (!have[m]) continue;
            double d = x[m] / HDGL_WAVE_SCALE - w->T[k][m] * c[m];
            r += d * d;
        }
        if (r < best_r) { best_r = r; best = k; }
    }
    return (unsigned)(((unsigned)best + (unsigned)w->S - shift(w, n) % (unsigned)w->S) % (unsigned)w->S);
}
