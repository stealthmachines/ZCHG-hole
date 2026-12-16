#include "axioms.h"
#include "total.h"

zi_t zi_make(int64_t a, int64_t b, int64_t c, int64_t d) { zi_t x = {a, b, c, d, 0}; return x; }
zi_t zi_zero(void) { return zi_make(0, 0, 0, 0); }
zi_t zi_inf(void)  { zi_t x = zi_make(0, 0, 0, 0); x.inf = 1; return x; }
int  zi_eq(zi_t x, zi_t y) {
    if (x.inf || y.inf) return x.inf == y.inf;
    return x.a == y.a && x.b == y.b && x.c == y.c && x.d == y.d;
}
zi_t zi_add(zi_t x, zi_t y) { return zi_make(x.a + y.a, x.b + y.b, x.c + y.c, x.d + y.d); }
zi_t zi_sub(zi_t x, zi_t y) { return zi_make(x.a - y.a, x.b - y.b, x.c - y.c, x.d - y.d); }
zi_t zi_mul(zi_t x, zi_t y) {
    /* (A + iB)(C + iD) = (AC - BD) + i(AD + BC), each product in Z[phi]: (p+q phi)(r+s phi) = (pr+qs) + (ps+qr+qs) phi */
    int64_t ac_a = x.a*y.a + x.b*y.b,         ac_b = x.a*y.b + x.b*y.a + x.b*y.b;
    int64_t bd_a = x.c*y.c + x.d*y.d,         bd_b = x.c*y.d + x.d*y.c + x.d*y.d;
    int64_t ad_a = x.a*y.c + x.b*y.d,         ad_b = x.a*y.d + x.b*y.c + x.b*y.d;
    int64_t bc_a = x.c*y.a + x.d*y.b,         bc_b = x.c*y.b + x.d*y.a + x.d*y.b;
    return zi_make(ac_a - bd_a, ac_b - bd_b, ad_a + bc_a, ad_b + bc_b);
}
zi_t zi_translate(zi_t x) { return zi_make(x.a + 1, x.b, x.c, x.d); }
zi_t zi_gather(zi_t x)    { return zi_make(x.a - 1, x.b, x.c, x.d); }
zi_t zi_fire(zi_t x)      { return zi_make(x.a + 2, x.b, x.c, x.d); }
zi_t zi_water(zi_t x)     { return zi_gather(x); }
zi_t zi_earth(zi_t x)     { return x; }
zi_t zi_air2(zi_t x)      { return zi_make(2*x.a + 1, 2*x.b, 2*x.c, 2*x.d); }

void zi_norm_i(zi_t x, int64_t *a, int64_t *b) {
    int64_t aa = x.a*x.a + x.b*x.b,   ab = x.a*x.b + x.b*x.a + x.b*x.b;       /* A*A */
    int64_t cc = x.c*x.c + x.d*x.d,   cd = x.c*x.d + x.d*x.c + x.d*x.d;       /* B*B */
    *a = aa + cc; *b = ab + cd;
}
int64_t zi_norm_phi(int64_t a, int64_t b) { return a*a + a*b - b*b; }
int64_t zi_norm_total(zi_t x) { int64_t a, b; zi_norm_i(x, &a, &b); return zi_norm_phi(a, b); }

int zi_inv(zi_t x, zi_t *out) {
    if (x.inf) { *out = zi_zero(); return 1; }
    if (x.a == 0 && x.b == 0 && x.c == 0 && x.d == 0) { *out = zi_inf(); return 2; }
    int64_t ma, mb; zi_norm_i(x, &ma, &mb);                  /* m = A^2 + B^2 in Z[phi] */
    int64_t n = zi_norm_phi(ma, mb);
    if (n != 1 && n != -1) { *out = zi_zero(); return 3; }   /* not a unit: reciprocal is outside the lattice */
    /* x^-1 = conj_i(x) / m ; m^-1 = N * sigma(m) with sigma(p+q phi) = (p+q) - q phi, and N = +-1 */
    zi_t cj = zi_make(x.a, x.b, -x.c, -x.d);
    zi_t minv = zi_make(n * (ma + mb), n * (-mb), 0, 0);
    *out = zi_mul(cj, minv);
    return 0;
}
zi_t zi_T(zi_t x, int *status) {
    zi_t r; int st = zi_inv(x, &r);
    if (status) *status = st;
    if (st == 2) return zi_inf();                            /* T(0) = 1 + infinity: the infinite state */
    if (st == 1) return zi_make(1, 0, 0, 0);                 /* T(inf) = 1 + 0 */
    if (st == 3) return zi_zero();
    return zi_translate(r);
}

int     zi_class(zi_t x) { (void)x; return 0; }              /* A9': one class */
int64_t zi_face(zi_t x)  { return x.inf ? 0 : x.a; }         /* A9': the integer offset */

zi_t zi_modq(zi_t x, uint64_t q) {
    if (q == 0) return zi_zero();                            /* total: reduction by zero collapses to the origin (total.h) */
    int64_t Q = (int64_t)q;
    int64_t v[4] = {x.a % Q, x.b % Q, x.c % Q, x.d % Q};
    for (int i = 0; i < 4; i++) if (v[i] < 0) v[i] += Q;
    return zi_make(v[0], v[1], v[2], v[3]);
}
zi_t zi_tower_step(zi_t s, uint64_t q) {
    zi_t t = zi_sub(zi_mul(s, s), zi_make(2, 0, 0, 0));
    return q ? zi_modq(t, q) : t;
}

/* ---- the carrier ---- */
zp_t zp_make(int64_t p, int64_t q) { zp_t x = {p, q}; return x; }
zp_t zp_swap(zp_t x) { return zp_make(x.q, x.p); }
zp_t zp_translate(zp_t x) { return zp_make(x.p + x.q, x.q); }
zp_t zp_gather(zp_t x) { return zp_make(x.p - x.q, x.q); }
zp_t zp_T(zp_t x) { return zp_make(x.p + x.q, x.p); }
zp_t zp_S(zp_t x) { return zp_make(x.q, x.p - x.q); }
int zp_same_point(zp_t x, zp_t y) { return x.p * y.q == y.p * x.q; }
int zp_identical(zp_t x, zp_t y) { return x.p == y.p && x.q == y.q; }
int zp_is_zero(zp_t x) { return x.p == 0 && x.q != 0; }
int zp_is_inf(zp_t x) { return x.q == 0 && x.p != 0; }
int64_t zp_gauge(zp_t x) { return zp_is_zero(x) ? x.q : zp_is_inf(x) ? x.p : 0; }
int64_t zp_norm(zp_t x) { return x.p * x.p - x.p * x.q - x.q * x.q; }
