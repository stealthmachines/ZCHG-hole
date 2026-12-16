/* hdgl_library.c - see hdgl_library.h. */
#define _POSIX_C_SOURCE 200809L
#include "hdgl_library.h"
#include <complex.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif
#define MAX_COEF 512
#define NPRIME 3
static const uint64_t PRIMES[NPRIME] = { (1ULL << 61) - 1ULL, 1000000007ULL, 998244353ULL };
static const char MAGIC[8] = { 'H', 'D', 'G', 'L', 'I', 'B', '2', 0 };

static uint64_t mulmod(uint64_t a, uint64_t b, uint64_t p) { return (uint64_t)(((__uint128_t)a * b) % p); }
static uint64_t powmod(uint64_t b, uint64_t e, uint64_t p) {
    uint64_t r = 1; b %= p;
    for (; e; e >>= 1) { if (e & 1) r = mulmod(r, b, p); b = mulmod(b, b, p); }
    return r;
}
static uint64_t invmod(uint64_t a, uint64_t p) { return powmod(a, p - 2, p); }
static uint64_t smod(int64_t v, uint64_t p) { int64_t r = v % (int64_t)p; return (uint64_t)(r < 0 ? r + (int64_t)p : r); }

/* ---------------------------------------------------------------- entries */

typedef struct {               /* one polynomial: scaled doubles + residues */
    int n;
    double c[MAX_COEF];
    uint64_t m[NPRIME][MAX_COEF];
    int bad[NPRIME];           /* a denominator vanished mod that prime */
} poly_t;

static void ladder_tick(const poly_t *N, const poly_t *D, uint8_t out[HDGL_TICK_BYTES]) {
    const double phi = (1.0 + sqrt(5.0)) / 2.0, ga = 2.0 * M_PI / (phi * phi);
    const double base = sqrt(phi) * pow(0.92, phi);
    float v[14];
    for (int k = 0; k < 7; k++) {
        double complex s = I * pow(phi, k - 3), num = 0, den = 0, p = 1;
        int top = N->n > D->n ? N->n : D->n;
        for (int i = 0; i < top; i++) {
            if (i < N->n) num += N->c[i] * p;
            if (i < D->n) den += D->c[i] * p;
            p *= s;
        }
        double complex h = (den != 0) ? num / den : 0;
        v[k] = (float)(pow(base, k) * cabs(h));
        double d = fmod(k * ga + carg(h), 2.0 * M_PI);
        if (d < 0) d += 2.0 * M_PI;
        v[7 + k] = (float)d;
    }
    memcpy(out, v, sizeof v);
}

/* H(1) = N(1)/D(1): which unit-orbit point (b > 0) equals it, if any. */
static void orbit_coord(const poly_t *N, const poly_t *D, int32_t out[2]) {
    out[0] = out[1] = 0;
    uint64_t r[NPRIME];
    for (int j = 0; j < NPRIME; j++) {
        if (N->bad[j] || D->bad[j]) return;
        uint64_t n1 = 0, d1 = 0;
        for (int i = 0; i < N->n; i++) n1 = (n1 + N->m[j][i]) % PRIMES[j];
        for (int i = 0; i < D->n; i++) d1 = (d1 + D->m[j][i]) % PRIMES[j];
        if (d1 == 0) return;
        r[j] = mulmod(n1, invmod(d1, PRIMES[j]), PRIMES[j]);
    }
    for (size_t k = 0; k < hdgl_orbit_count(); k++) {
        hdgl_xi_t p;
        hdgl_orbit_point(k, &p);
        if (p.b <= 0) continue;
        int ok = 1;
        for (int j = 0; j < NPRIME && ok; j++)
            ok = smod(p.a, PRIMES[j]) == mulmod(r[j], smod(p.b, PRIMES[j]), PRIMES[j]);
        if (ok) { out[0] = (int32_t)p.a; out[1] = (int32_t)p.b; return; }
    }
}

/* -------------------------------------------------------------- the index */

typedef struct { long double mant; long e10; } big_t;   /* mant * 10^e10 */

static big_t parse_decimal(const char *s, const char *end, uint64_t mod[NPRIME], int *neg) {
    big_t b = { 0.0L, 0 };
    int digits = 0;
    *neg = 0;
    for (int j = 0; j < NPRIME; j++) mod[j] = 0;
    if (s < end && *s == '-') { *neg = 1; s++; }
    for (; s < end && *s >= '0' && *s <= '9'; s++) {
        int d = *s - '0';
        for (int j = 0; j < NPRIME; j++) mod[j] = (mulmod(mod[j], 10, PRIMES[j]) + (uint64_t)d) % PRIMES[j];
        if (digits < 19) { b.mant = b.mant * 10.0L + d; if (b.mant != 0) digits++; }
        else b.e10++;
    }
    return b;
}

/* parse ["p/q", ...] starting at '[' into scaled-later bigs and residues */
static int parse_coefs(const char *p, big_t *val, int *neg, uint64_t res[NPRIME][MAX_COEF], int bad[NPRIME]) {
    int n = 0;
    if (*p != '[') return -1;
    for (p++; *p && *p != ']'; ) {
        if (*p != '"') { p++; continue; }
        const char *a = ++p, *slash = NULL;
        while (*p && *p != '"') { if (*p == '/') slash = p; p++; }
        if (!*p || n >= MAX_COEF) return -1;
        const char *qend = p++;
        uint64_t pm[NPRIME], qm[NPRIME];
        int pn, qn;
        big_t pv = parse_decimal(a, slash ? slash : qend, pm, &pn);
        big_t qv = { 1.0L, 0 };
        for (int j = 0; j < NPRIME; j++) qm[j] = 1;
        if (slash) qv = parse_decimal(slash + 1, qend, qm, &qn);
        val[n].mant = qv.mant != 0 ? pv.mant / qv.mant : 0;
        val[n].e10 = pv.e10 - qv.e10;
        neg[n] = pn;
        for (int j = 0; j < NPRIME; j++) {
            if (qm[j] == 0) { bad[j] = 1; continue; }
            uint64_t v = mulmod(pm[j], invmod(qm[j], PRIMES[j]), PRIMES[j]);
            res[j][n] = pn ? (PRIMES[j] - v) % PRIMES[j] : v;
        }
        n++;
    }
    return n;
}

static void scale_into(poly_t *P, const big_t *v, const int *neg, int n, long emax) {
    P->n = n;
    for (int i = 0; i < n; i++) {
        double c = v[i].mant == 0 ? 0.0 : (double)(v[i].mant * powl(10.0L, (long double)(v[i].e10 - emax)));
        P->c[i] = neg[i] ? -c : c;
    }
}

static long max_e10(const big_t *v, int n, long cur) {
    for (int i = 0; i < n; i++) {
        if (v[i].mant == 0) continue;
        long e = v[i].e10 + (long)floorl(log10l(fabsl(v[i].mant)));
        if (e > cur) cur = e;
    }
    return cur;
}

static int write_entry(FILE *f, uint32_t number, const poly_t *N, const poly_t *D) {
    int32_t c[2];
    uint8_t t[HDGL_TICK_BYTES];
    orbit_coord(N, D, c);
    ladder_tick(N, D, t);
    return fwrite(&number, 4, 1, f) == 1 && fwrite(c, 4, 2, f) == 2 && fwrite(t, 1, sizeof t, f) == sizeof t;
}

long hdgl_library_index(const char *jsonl, const char *cache) {
    FILE *in = fopen(jsonl, "r");
    if (!in) return -1;
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp", cache);
    FILE *out = fopen(tmp, "wb");
    if (!out) { fclose(in); return -1; }
    uint32_t count = 0;
    fwrite(MAGIC, 1, 8, out); fwrite(&count, 4, 1, out);
    static poly_t N, D;
    static big_t nv[MAX_COEF], dv[MAX_COEF];
    static int nneg[MAX_COEF], dneg[MAX_COEF];
    char *line = NULL; size_t cap = 0; long rc = 0;
    while (getline(&line, &cap, in) > 0) {
        const char *num = strstr(line, "\"numerator\": ["), *den = strstr(line, "\"denominator\": [");
        const char *dn = strstr(line, "\"discovery_number\": ");
        if (!num || !den || !dn) { rc = -1; break; }
        memset(N.bad, 0, sizeof N.bad); memset(D.bad, 0, sizeof D.bad);
        int nn = parse_coefs(strchr(num, '['), nv, nneg, N.m, N.bad);
        int nd = parse_coefs(strchr(den, '['), dv, dneg, D.m, D.bad);
        if (nn < 0 || nd < 0) { rc = -1; break; }
        long emax = max_e10(dv, nd, max_e10(nv, nn, -100000));   /* scale N and D alike */
        scale_into(&N, nv, nneg, nn, emax);
        scale_into(&D, dv, dneg, nd, emax);
        if (!write_entry(out, (uint32_t)strtoul(dn + 20, NULL, 10), &N, &D)) { rc = -1; break; }
        count++;
    }
    free(line);
    fclose(in);
    if (rc == 0 && (fseek(out, 8, SEEK_SET) != 0 || fwrite(&count, 4, 1, out) != 1)) rc = -1;
    if (fclose(out) != 0) rc = -1;
    if (rc == 0 && rename(tmp, cache) != 0) rc = -1;
    if (rc != 0) { remove(tmp); return -1; }
    return (long)count;
}

/* ------------------------------------------------------------- the tables */

static uint64_t fnv(const uint8_t *p, size_t n) {          /* word-wise multiply-xor */
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        h = (h ^ w) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 29;
    }
    return h;
}

static int lattice_build(hdgl_library_t *L);

static int build_hashes(hdgl_library_t *L) {
    L->hcap = 1;
    while (L->hcap < 2u * L->count + 2u) L->hcap <<= 1;
    L->by_number = calloc(L->hcap, 4);
    L->by_tick = calloc(L->hcap, 4);
    if (!L->by_number || !L->by_tick) return -1;
    uint32_t m = L->hcap - 1;
    for (uint32_t i = 0; i < L->count; i++) {
        uint32_t h = (uint32_t)(L->number[i] * 2654435761u) & m;
        while (L->by_number[h]) h = (h + 1) & m;
        L->by_number[h] = i + 1;
        if (hdgl_library_find_tick(L, L->tick[i]) >= 0) continue;   /* first one keeps it */
        h = (uint32_t)fnv(L->tick[i], HDGL_TICK_BYTES) & m;
        while (L->by_tick[h]) h = (h + 1) & m;
        L->by_tick[h] = i + 1;
    }
    return lattice_build(L);
}

long hdgl_library_find_tick(const hdgl_library_t *L, const uint8_t tick[HDGL_TICK_BYTES]) {
    uint32_t m = L->hcap - 1, h = (uint32_t)fnv(tick, HDGL_TICK_BYTES) & m;
    for (; L->by_tick[h]; h = (h + 1) & m)
        if (memcmp(L->tick[L->by_tick[h] - 1], tick, HDGL_TICK_BYTES) == 0) return (long)L->by_tick[h] - 1;
    return -1;
}

long hdgl_library_find_number(const hdgl_library_t *L, uint32_t number) {
    uint32_t m = L->hcap - 1, h = (uint32_t)(number * 2654435761u) & m;
    for (; L->by_number[h]; h = (h + 1) & m)
        if (L->number[L->by_number[h] - 1] == number) return (long)L->by_number[h] - 1;
    return -1;
}

static int alloc_entries(hdgl_library_t *L, uint32_t count) {
    memset(L, 0, sizeof *L);
    L->count = count;
    L->number = calloc(count ? count : 1, 4);
    L->coord = calloc(count ? count : 1, sizeof *L->coord);
    L->tick = calloc(count ? count : 1, sizeof *L->tick);
    return (L->number && L->coord && L->tick) ? 0 : -1;
}

int hdgl_library_load(hdgl_library_t *L, const char *cache) {
    FILE *f = fopen(cache, "rb");
    if (!f) return -1;
    char magic[8]; uint32_t count;
    if (fread(magic, 1, 8, f) != 8 || memcmp(magic, MAGIC, 8) != 0 || fread(&count, 4, 1, f) != 1 ||
        alloc_entries(L, count) != 0) { fclose(f); return -1; }
    for (uint32_t i = 0; i < count; i++)
        if (fread(&L->number[i], 4, 1, f) != 1 || fread(L->coord[i], 4, 2, f) != 2 ||
            fread(L->tick[i], 1, HDGL_TICK_BYTES, f) != HDGL_TICK_BYTES) { fclose(f); hdgl_library_free(L); return -1; }
    fclose(f);
    return build_hashes(L);
}

/* ------------------------------------------------------- emergent lattice */

double hdgl_phi_emergent(void) {
    double x = 1.5;                                  /* any seed > 1/2 */
    for (int i = 0; i < 64; i++) {
        double nx = x - (x * x - x - 1.0) / (2.0 * x - 1.0);
        if (nx == x) break;
        x = nx;
    }
    return x;
}

void hdgl_lattice_ladder(int depth, int rp, int rq, int gp, int gq, uint8_t out[HDGL_TICK_BYTES]) {
    const double phi = hdgl_phi_emergent(), ga = 2.0 * M_PI / (phi * phi);
    const double base = sqrt(phi) * pow(0.92, phi), rho = (double)rp / rq, gam = (double)gp / gq;
    float v[14];
    for (int k = 0; k < 7; k++) {
        double complex s = I * pow(phi, k - 3);
        double R = pow(rho, depth - 1), C = pow(gam, depth - 1);
        double complex z = R + 1.0 / (s * C);                         /* last stage */
        for (int m = depth - 2; m >= 0; m--) {
            R = pow(rho, m); C = pow(gam, m);
            z = R + 1.0 / (s * C + 1.0 / z);
        }
        v[k] = (float)(pow(base, k) * cabs(z));
        double d = fmod(k * ga + carg(z), 2.0 * M_PI);
        if (d < 0) d += 2.0 * M_PI;
        v[7 + k] = (float)d;
    }
    memcpy(out, v, sizeof v);
}

static uint64_t golden_fold(uint64_t acc, uint64_t *c, const void *p, size_t len) {
    const uint64_t P = (1ULL << 61) - 1, G = 0x9E3779B97F4A7C15ULL % P;
    for (size_t o = 0; o < len; o += 4) {
        uint32_t w = 0;
        memcpy(&w, (const uint8_t *)p + o, len - o < 4 ? len - o : 4);
        acc = (uint64_t)(((__uint128_t)w * *c + acc) % P);
        *c += G; if (*c >= P) *c -= P;
    }
    return acc;
}

static int lattice_build(hdgl_library_t *L) {
    int H = HDGL_LATTICE_HEIGHT, rp[256], rq[256], nr = 0;
    for (int h = 1; h <= H; h++)                        /* height, then p, then q */
        for (int p = 1; p <= h; p++)
            for (int q = 1; q <= h; q++) {
                if ((p != h && q != h)) continue;
                int a = p, b = q;
                while (b) { int t = a % b; a = b; b = t; }
                if (a != 1) continue;
                rp[nr] = p; rq[nr] = q; nr++;
            }
    L->lat_nr = (uint32_t)nr;
    L->lat_count = (uint32_t)(HDGL_LATTICE_DEPTH * nr * nr);
    L->lat_tick = malloc((size_t)L->lat_count * HDGL_TICK_BYTES);
    uint32_t cap = 1;
    while (cap < 2 * L->lat_count) cap <<= 1;
    L->lat_hcap = cap;
    L->lat_by_tick = calloc(cap, sizeof(uint32_t));
    if (!L->lat_tick || !L->lat_by_tick) return -1;
    uint64_t c = 1, g = 0;
    for (uint32_t i = 0; i < L->lat_count; i++) {
        int n = (int)(i / (uint32_t)(nr * nr)) + 1, r = (int)(i / (uint32_t)nr % (uint32_t)nr), m = (int)(i % (uint32_t)nr);
        hdgl_lattice_ladder(n, rp[r], rq[r], rp[m], rq[m], L->lat_tick[i]);
        uint32_t h = (uint32_t)fnv(L->lat_tick[i], HDGL_TICK_BYTES) & (cap - 1);
        while (L->lat_by_tick[h]) {
            if (!memcmp(L->lat_tick[L->lat_by_tick[h] - 1], L->lat_tick[i], HDGL_TICK_BYTES)) break;  /* keep the first */
            h = (h + 1) & (cap - 1);
        }
        if (!L->lat_by_tick[h]) L->lat_by_tick[h] = i + 1;
        g = golden_fold(g, &c, L->lat_tick[i], HDGL_TICK_BYTES);
    }
    uint64_t c2 = 1, lib = 0;
    for (uint32_t i = 0; i < L->count; i++) {
        lib = golden_fold(lib, &c2, &L->number[i], 4);
        lib = golden_fold(lib, &c2, L->tick[i], HDGL_TICK_BYTES);
    }
    L->genome64 = (g << 32) | (lib & 0xffffffffu);
    return 0;
}

long hdgl_lattice_find_tick(const hdgl_library_t *L, const uint8_t tick[HDGL_TICK_BYTES]) {
    if (!L->lat_by_tick) return -1;
    uint32_t m = L->lat_hcap - 1, h = (uint32_t)fnv(tick, HDGL_TICK_BYTES) & m;
    for (; L->lat_by_tick[h]; h = (h + 1) & m)
        if (memcmp(L->lat_tick[L->lat_by_tick[h] - 1], tick, HDGL_TICK_BYTES) == 0) return (long)L->lat_by_tick[h] - 1;
    return -1;
}

int hdgl_library_builtin(hdgl_library_t *L, uint32_t count) {
    if (count > MAX_COEF - 2 || alloc_entries(L, count) != 0) return -1;
    /* Z(n+1) = 1 + 1/(s + 1/Z(n)): with Z = N/D, N' = sN + D + N, D' = sN + D */
    static poly_t N, D, T;
    memset(&N, 0, sizeof N); memset(&D, 0, sizeof D);
    N.n = 2; N.c[0] = N.c[1] = 1; D.n = 2; D.c[0] = 0; D.c[1] = 1;
    for (int j = 0; j < NPRIME; j++) { N.m[j][0] = N.m[j][1] = 1; D.m[j][0] = 0; D.m[j][1] = 1; }
    for (uint32_t n = 1; n <= count; n++) {
        L->number[n - 1] = n;
        orbit_coord(&N, &D, L->coord[n - 1]);
        ladder_tick(&N, &D, L->tick[n - 1]);
        T.n = N.n + 1;
        double big = 0;
        for (int i = 0; i < T.n; i++) {
            double sn = i ? N.c[i - 1] : 0, d = i < D.n ? D.c[i] : 0;
            T.c[i] = sn + d;
            if (fabs(T.c[i] + (i < N.n ? N.c[i] : 0)) > big) big = fabs(T.c[i] + (i < N.n ? N.c[i] : 0));
            for (int j = 0; j < NPRIME; j++)
                T.m[j][i] = ((i ? N.m[j][i - 1] : 0) + (i < D.n ? D.m[j][i] : 0)) % PRIMES[j];
        }
        for (int i = 0; i < T.n; i++) {
            double nn = T.c[i] + (i < N.n ? N.c[i] : 0);
            for (int j = 0; j < NPRIME; j++) N.m[j][i] = (T.m[j][i] + (i < N.n ? N.m[j][i] : 0)) % PRIMES[j];
            N.c[i] = nn / big;            /* keep the doubles in range; H is scale-free */
            D.c[i] = T.c[i] / big;
            for (int j = 0; j < NPRIME; j++) D.m[j][i] = T.m[j][i];
        }
        N.n = D.n = T.n;
    }
    return build_hashes(L);
}

void hdgl_library_free(hdgl_library_t *L) {
    free(L->number); free(L->coord); free(L->tick); free(L->by_number); free(L->by_tick);
    free(L->lat_tick); free(L->lat_by_tick);
    memset(L, 0, sizeof *L);
}
