/* hdgl_static.c - see include/hdgl_static.h */
#include "hdgl_static.h"
#include <math.h>
#include <string.h>

static double window_u(double shift, int k, int cells) {
    double u = ((double)k + 0.5) / cells + shift;
    return u - floor(u);
}

/* energy envelope as the post's normalize_template: mean-normalised, centred, unit length */
static void norm_template(const double *e, int n, double *t) {
    double mean = 0;
    for (int i = 0; i < n; i++) mean += e[i];
    mean /= n;
    if (mean < 1e-12) mean = 1e-12;
    double c = 0, nn = 0;
    for (int i = 0; i < n; i++) { t[i] = e[i] / mean; c += t[i]; }
    c /= n;
    for (int i = 0; i < n; i++) { t[i] -= c; nn += t[i] * t[i]; }
    nn = sqrt(nn);
    for (int i = 0; i < n; i++) t[i] = nn < 1e-9 ? 0 : t[i] / nn;
}

static void atom_template(const hdgl_static_t *s, size_t atom, double shift, double *t) {
    double e[HDGL_STATIC_CELLS_MAX];
    for (int k = 0; k < s->cells; k++) e[k] = hdgl_atom_eval(s->lib, atom, window_u(shift, k, s->cells));
    norm_template(e, s->cells, t);
}

#define SHIFTS 8

/* The alphabet: two atoms are one class if their envelopes correlate above
 * `equiv` at any of 8 phase windows (the lattice picks the window, so
 * atoms that can look alike at one window must not be told apart). */
int hdgl_static_init(hdgl_static_t *s, const hdgl_atom_lib_t *lib, int cells, double equiv) {
    if (cells < 4 || cells > HDGL_STATIC_CELLS_MAX) return -1;
    s->lib = lib; s->cells = cells; s->n_alpha = 0;
    static double t[SHIFTS][HDGL_ATOM_MAX][HDGL_STATIC_CELLS_MAX];
    for (int h = 0; h < SHIFTS; h++)
        for (size_t i = 0; i < lib->count; i++) atom_template(s, i, (double)h / SHIFTS, t[h][i]);
    int cls[HDGL_ATOM_MAX];
    for (size_t i = 0; i < lib->count; i++) cls[i] = -1;
    for (size_t i = 0; i < lib->count; i++) {                       /* connected components of the similarity graph */
        if (cls[i] >= 0) continue;
        cls[i] = (int)s->n_alpha;
        s->alphabet[s->n_alpha++] = i;
        for (size_t j = i + 1; j < lib->count; j++) {
            if (cls[j] >= 0) continue;
            double best = -2;
            for (int h = 0; h < SHIFTS; h++) {
                double d = 0;
                for (int k = 0; k < cells; k++) d += t[h][i][k] * t[h][j][k];
                if (d > best) best = d;
            }
            if (best >= equiv) cls[j] = cls[i];
        }
    }
    s->bits = 0;
    while ((2u << s->bits) <= s->n_alpha) s->bits++;
    return 0;
}

static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double unif(uint64_t *r) { return ((double)(xs(r) >> 11) + 0.5) / 9007199254740992.0; }

void hdgl_static_frame(const hdgl_static_t *s, size_t atom, double shift, int k, uint64_t *rng,
                       uint8_t out[HDGL_STATIC_SAMPLES]) {
    double m = hdgl_atom_eval(s->lib, atom, window_u(shift, k, s->cells));   /* variance multiplier */
    double sd = 30.0 * sqrt(m);
    for (int i = 0; i < HDGL_STATIC_SAMPLES; i += 2) {                       /* Box-Muller */
        double a = sqrt(-2.0 * log(unif(rng))), b = 6.283185307179586 * unif(rng);
        double g[2] = { a * cos(b), a * sin(b) };
        for (int j = 0; j < 2 && i + j < HDGL_STATIC_SAMPLES; j++) {
            double v = floor(sd * g[j] + 0.5);
            if (v > 127) v = 127;
            if (v < -127) v = -127;
            out[i + j] = (uint8_t)(int8_t)v;
        }
    }
}

size_t hdgl_static_read(const hdgl_static_t *s, double shift, const uint8_t (*frames)[HDGL_STATIC_SAMPLES],
                        double *r2) {
    double e[HDGL_STATIC_CELLS_MAX], t[HDGL_STATIC_CELLS_MAX], q[HDGL_STATIC_CELLS_MAX];
    for (int k = 0; k < s->cells; k++) {
        double a = 0;
        for (int i = 0; i < HDGL_STATIC_SAMPLES; i++) { double v = (int8_t)frames[k][i]; a += v * v; }
        e[k] = a / HDGL_STATIC_SAMPLES;
    }
    norm_template(e, s->cells, t);
    size_t best = s->alphabet[0];
    double bd = -2;
    for (size_t a = 0; a < s->n_alpha; a++) {
        atom_template(s, s->alphabet[a], shift, q);
        double d = 0;
        for (int k = 0; k < s->cells; k++) d += t[k] * q[k];
        if (d > bd) { bd = d; best = s->alphabet[a]; }
    }
    if (r2) *r2 = bd * bd;
    return best;
}
