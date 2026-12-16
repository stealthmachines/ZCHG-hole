/* hdgl_fib.c - see hdgl_fib.h (forum post 1271 #4) */
#include "hdgl_fib.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

static const double OMEGA = 1.6180339887498949;

typedef struct { double p, e, angle; int64_t k; hdgl_vec_t s_plus; } res_t;

static res_t resolve(int64_t a, int64_t b) {
    res_t r;
    r.p = (double)a * OMEGA + (double)(b - a);
    r.e = r.p > 0 ? 1.0 / r.p : 1.0;
    r.k = (a == 0 && b == 1) ? 0 : llround(log(r.p) / log(OMEGA));
    r.angle = (double)r.k * 2.0 * M_PI * (2.0 - OMEGA);
    r.s_plus = (hdgl_vec_t){ cos(r.angle), sin(r.angle), (double)r.k };
    return r;
}

static int reserve(void **p, size_t *cap, size_t need, size_t size) {
    if (need <= *cap) return 0;
    size_t c = *cap ? *cap : 64;
    while (c < need) c *= 2;
    void *q = realloc(*p, c * size);
    if (!q) return -1;
    *p = q; *cap = c;
    return 0;
}
static int add_v(hdgl_fib_t *t, hdgl_vec_t v) {
    if (reserve((void **)&t->v, &t->cv, t->nv + 1, sizeof *t->v)) return -1;
    t->v[t->nv] = v;
    return (int)t->nv++;
}
static int add_e(hdgl_fib_t *t, uint32_t u, uint32_t v) {
    if (reserve((void **)&t->e, &t->ce, t->ne + 1, sizeof *t->e)) return -1;
    t->e[t->ne][0] = u; t->e[t->ne][1] = v; t->ne++;
    return 0;
}
static int add_f(hdgl_fib_t *t, uint32_t u, uint32_t v, uint32_t w) {
    if (reserve((void **)&t->f, &t->cf, t->nf + 1, sizeof *t->f)) return -1;
    t->f[t->nf][0] = u; t->f[t->nf][1] = v; t->f[t->nf][2] = w; t->nf++;
    return 0;
}

static void simplex(hdgl_fib_t *t) {
    res_t r = resolve(t->a, t->b);
    t->nv = t->ne = t->nf = 0;
    int64_t vdim = r.k + 1;
    int n = (int)(vdim < 8 ? vdim : 8);
    for (int i = 0; i < n; i++) {
        double ph = r.angle + 2.0 * M_PI * i / n;
        add_v(t, (hdgl_vec_t){ r.p * cos(ph), r.p * sin(ph), i * r.e });
    }
    for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++) add_e(t, (uint32_t)i, (uint32_t)j);
    for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++) for (int l = j + 1; l < n; l++)
        add_f(t, (uint32_t)i, (uint32_t)j, (uint32_t)l);
    t->k = r.k;
    t->parity = t->b * (t->b - t->a) - t->a * t->a;
}

void hdgl_fib_init(hdgl_fib_t *t) {
    memset(t, 0, sizeof *t);
    t->a = 0; t->b = 1;
    simplex(t);
}

void hdgl_fib_free(hdgl_fib_t *t) { free(t->v); free(t->e); free(t->f); memset(t, 0, sizeof *t); }

/* edge hash: (min, max) -> midpoint vertex */
typedef struct { uint64_t *key; uint32_t *val; size_t mask; } emap_t;
static uint64_t ekey(uint32_t u, uint32_t v) { return u < v ? (uint64_t)u << 32 | v : (uint64_t)v << 32 | u; }
static uint32_t emap_get(const emap_t *m, uint32_t u, uint32_t v) {
    uint64_t k = ekey(u, v);
    for (size_t h = (k * 0x9E3779B97F4A7C15ULL >> 20) & m->mask;; h = (h + 1) & m->mask)
        if (m->key[h] == k + 1) return m->val[h];
}

static hdgl_vec_t rot(hdgl_vec_t v, double a) {
    return (hdgl_vec_t){ v.x * cos(a) - v.y * sin(a), v.x * sin(a) + v.y * cos(a), v.z };
}

int hdgl_fib_step(hdgl_fib_t *t) {
    int64_t na = t->b, nb = t->a + t->b;
    t->a = na; t->b = nb;
    if (t->b <= 5) { simplex(t); return 0; }
    res_t r = resolve(t->a, t->b);
    int64_t parity = t->b * (t->b - t->a) - t->a * t->a;
    double alpha = r.e * (double)t->a * OMEGA, beta = r.e * (double)(t->b - t->a);
    size_t ne0 = t->ne, nf0 = t->nf;
    uint32_t (*E)[2] = malloc(ne0 * sizeof *E), (*F)[3] = malloc(nf0 * sizeof *F);
    if ((ne0 && !E) || (nf0 && !F)) { free(E); free(F); return -1; }
    memcpy(E, t->e, ne0 * sizeof *E); memcpy(F, t->f, nf0 * sizeof *F);
    emap_t m;
    size_t cap = 1;
    while (cap < 2 * ne0 + 2) cap <<= 1;
    m.mask = cap - 1; m.key = calloc(cap, 8); m.val = malloc(cap * 4);
    if (!m.key || !m.val) { free(E); free(F); free(m.key); free(m.val); return -1; }
    t->ne = t->nf = 0;
    for (size_t i = 0; i < ne0; i++) {                       /* midpoints; each edge in two */
        hdgl_vec_t u = t->v[E[i][0]], v = t->v[E[i][1]];
        hdgl_vec_t w = rot((hdgl_vec_t){ alpha * u.x + beta * v.x, alpha * u.y + beta * v.y, alpha * u.z + beta * v.z }, r.angle);
        int wi = add_v(t, w);
        if (wi < 0) return -1;
        uint64_t k = ekey(E[i][0], E[i][1]);
        size_t h = (k * 0x9E3779B97F4A7C15ULL >> 20) & m.mask;
        while (m.key[h]) h = (h + 1) & m.mask;
        m.key[h] = k + 1; m.val[h] = (uint32_t)wi;
        add_e(t, E[i][0], (uint32_t)wi); add_e(t, (uint32_t)wi, E[i][1]);
    }
    for (size_t i = 0; i < nf0; i++) {
        uint32_t u = F[i][0], v = F[i][1], z = F[i][2];
        uint32_t wuv = emap_get(&m, u, v), wvz = emap_get(&m, v, z), wzu = emap_get(&m, z, u);
        add_e(t, wuv, wvz); add_e(t, wvz, wzu); add_e(t, wzu, wuv);
        add_f(t, u, wuv, wzu); add_f(t, v, wvz, wuv); add_f(t, z, wzu, wvz);
        if (parity == 1) {
            hdgl_vec_t a = t->v[wuv], b = t->v[wvz];
            double c1 = r.e * (double)t->a * OMEGA, c2 = r.e * (double)(t->b - t->a);
            int ci = add_v(t, (hdgl_vec_t){ c1 * a.x + c2 * b.x + r.s_plus.x, c1 * a.y + c2 * b.y + r.s_plus.y,
                                            c1 * a.z + c2 * b.z + r.s_plus.z });
            if (ci < 0) return -1;
            add_e(t, wuv, (uint32_t)ci); add_e(t, wvz, (uint32_t)ci); add_e(t, wzu, (uint32_t)ci);
            add_f(t, wuv, wvz, (uint32_t)ci); add_f(t, wvz, wzu, (uint32_t)ci); add_f(t, wzu, wuv, (uint32_t)ci);
        } else {
            add_f(t, wuv, wvz, wzu);
        }
    }
    free(E); free(F); free(m.key); free(m.val);
    t->k = r.k;
    t->parity = parity;
    return 0;
}

void hdgl_fib_block(const hdgl_fib_t *t, uint8_t out[256]) {
    memset(out, 0, 256);
    uint32_t v = (uint32_t)t->nv, e = (uint32_t)t->ne, f = (uint32_t)t->nf;
    int64_t euler = (int64_t)t->nv - (int64_t)t->ne + (int64_t)t->nf;
    memcpy(out, &v, 4); memcpy(out + 4, &e, 4); memcpy(out + 8, &f, 4);
    memcpy(out + 16, &t->parity, 8); memcpy(out + 24, &euler, 8);
    size_t first = t->nv > 9 ? t->nv - 9 : 0;
    for (size_t i = first; i < t->nv; i++) memcpy(out + 32 + 24 * (i - first), &t->v[i], 24);
}
