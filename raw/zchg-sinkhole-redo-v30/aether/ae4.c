/* ae4.c - see ae4.h */
#include "ae4.h"
#include <string.h>

typedef uint64_t u64;
typedef __uint128_t u128;
#define NL AE4_L
#define TL AE4_TL
#define MBITS 4253
#define TOPMASK ((1ULL << (MBITS - 64 * 66)) - 1)         /* limb 66 holds 29 bits */

static void add_n(u64 *r, const u64 *x, const u64 *y, int n) { u64 c = 0; for (int i = 0; i < n; i++) { u128 t = (u128)x[i] + y[i] + c; r[i] = (u64)t; c = (u64)(t >> 64); } }
static void sub_n(u64 *r, const u64 *x, const u64 *y, int n) { u64 b = 0; for (int i = 0; i < n; i++) { u128 t = (u128)x[i] - y[i] - b; r[i] = (u64)t; b = (u64)(t >> 64) & 1; } }
static void mul_low(u64 *r, const u64 *x, const u64 *y) {          /* r = x * y mod 2^4096 */
    u64 acc[NL]; memset(acc, 0, sizeof acc);
    for (int i = 0; i < NL; i++) {
        if (!x[i]) continue;                                            /* a zero limb adds nothing: exact, and the strand's fold is sparse */
        u64 c = 0;
        for (int j = 0; i + j < NL; j++) { u128 t = (u128)x[i] * y[j] + acc[i + j] + c; acc[i + j] = (u64)t; c = (u64)(t >> 64); }
    }
    memcpy(r, acc, sizeof acc);
}

/* ------------------------------------------------------------------ phi */

static u64 PHI[NL], UNIT[NL]; static int phi_ready;

const u64 *ae4_phi(void) {
    if (phi_ready) return PHI;
    enum { W = 40, K = 3000 };                    /* F_K / F_{K+1} equals 1/phi to 2^-4100 */
    u64 f0[W] = {0}, f1[W] = {1}, t[W];
    for (int i = 0; i < K; i++) { add_n(t, f0, f1, W); memcpy(f0, f1, sizeof f0); memcpy(f1, t, sizeof f1); }   /* (F_K, F_{K+1}) */
    u64 q[NL]; memset(q, 0, sizeof q);
    u64 R[W]; memset(R, 0, sizeof R);
    int nbits = 4096 + 64 * 33;                    /* bits of F_K << 4096, above which it is zero */
    for (int bit = nbits - 1; bit >= 0; bit--) {
        for (int i = W - 1; i > 0; i--) { R[i] = R[i] << 1 | R[i - 1] >> 63; }
        R[0] <<= 1;
        if (bit >= 4096) { int s = bit - 4096; R[0] |= (f0[s / 64] >> (s % 64)) & 1; }
        int ge = 1; for (int i = W - 1; i >= 0; i--) { if (R[i] != f1[i]) { ge = R[i] > f1[i]; break; } }
        if (ge) { sub_n(R, R, f1, W); if (bit < 4096) q[bit / 64] |= 1ULL << (bit % 64); }
    }
    memcpy(PHI, q, sizeof q);
    add_n(UNIT, PHI, PHI, NL);
    phi_ready = 1;
    return PHI;
}

/* -------------------------------------------------------------- the ring */

void ae4_fire(ae4_xi_t *x) { u64 na[NL]; add_n(na, x->a, x->b, NL); memcpy(x->b, x->a, sizeof na); memcpy(x->a, na, sizeof na); }
void ae4_water(ae4_xi_t *x) { u64 pb[NL]; sub_n(pb, x->a, x->b, NL); memcpy(x->a, x->b, sizeof pb); memcpy(x->b, pb, sizeof pb); }

int ae4_trinity(const ae4_xi_t *x) {
    u64 aa[NL], ab[NL], bb[NL], n[NL], one[NL] = {1}, m1[NL];
    mul_low(aa, x->a, x->a); mul_low(ab, x->a, x->b); mul_low(bb, x->b, x->b);
    add_n(n, bb, ab, NL); sub_n(n, n, aa, NL);
    memset(m1, 0xff, sizeof m1);
    return !memcmp(n, one, sizeof n) || !memcmp(n, m1, sizeof n);
}

int ae4_is_origin(const ae4_xi_t *x) {
    u64 acc = 0; for (int i = 0; i < NL; i++) acc |= x->a[i] | x->b[i];
    return acc == 0;
}

int ae4_cassini(const ae4_xi_t *x) {
    if (ae4_is_origin(x)) return 2;                          /* the forced origin has its own parity state */
    u64 aa[NL], ab[NL], bb[NL], n[NL], one[NL] = {1}, m1[NL];
    mul_low(aa, x->a, x->a); mul_low(ab, x->a, x->b); mul_low(bb, x->b, x->b);
    add_n(n, bb, ab, NL); sub_n(n, n, aa, NL);
    memset(m1, 0xff, sizeof m1);
    if (!memcmp(n, one, sizeof n)) return 0;
    if (!memcmp(n, m1, sizeof n)) return 1;
    return -1;
}

void ae4_start(ae4_xi_t *x, uint64_t n) {
    u64 a[NL] = {0}, b[NL] = {1}, c[NL], d[NL], t[NL], u[NL];       /* (F_0, F_1) */
    for (int i = 63; i >= 0; i--) {
        add_n(t, b, b, NL); sub_n(t, t, a, NL); mul_low(c, a, t);   /* F_2k = F_k (2 F_{k+1} - F_k) */
        mul_low(t, a, a); mul_low(u, b, b); add_n(d, t, u, NL);     /* F_2k+1 = F_k^2 + F_{k+1}^2 */
        if ((n >> i) & 1) { memcpy(a, d, sizeof a); add_n(b, c, d, NL); } else { memcpy(a, c, sizeof a); memcpy(b, d, sizeof b); }
    }
    memcpy(x->a, b, sizeof b);                                      /* a = F_{n+1} */
    memcpy(x->b, a, sizeof a);                                      /* b = F_n */
}

void ae4_theta(const ae4_xi_t *x, u64 th[NL]) {
    ae4_phi();
    u64 p[NL], q[NL]; mul_low(p, x->a, PHI); mul_low(q, x->b, UNIT); add_n(th, p, q, NL);
}
void ae4_theta_add(u64 r[NL], const u64 x[NL], const u64 y[NL]) { add_n(r, x, y, NL); }
unsigned ae4_digit(const u64 th[NL], int p) {
    int o = 4096 - 12 * (p + 1);
    if (o < 0) { return (unsigned)((th[0] << (-o)) & 4095); }
    int li = o / 64, sh = o % 64; u128 v = th[li]; if (li + 1 < NL) v |= (u128)th[li + 1] << 64;
    return (unsigned)((v >> sh) & 4095);
}
u64 ae4_top64(const u64 th[NL]) { return th[NL - 1]; }

/* ------------------------------------------------------------ the tower */

static void fold(u64 r[TL]) {                                       /* reduce a value below 2^4254 modulo 2^4253 - 1 */
    for (int k = 0; k < 2; k++) {
        u64 hi = r[66] >> 29; r[66] &= TOPMASK;
        u64 c = hi; for (int i = 0; i < TL && c; i++) { u128 t = (u128)r[i] + c; r[i] = (u64)t; c = (u64)(t >> 64); }
    }
    int all = r[66] == TOPMASK; for (int i = 0; i < 66 && all; i++) all = r[i] == ~0ULL;
    if (all) memset(r, 0, TL * sizeof(u64));
}
static void addmod(u64 r[TL], const u64 x[TL], const u64 y[TL]) { add_n(r, x, y, TL); fold(r); }

void ae4_tower(u64 s[TL]) {                                         /* s <- s^2 - 2 */
    u64 P[2 * TL]; memset(P, 0, sizeof P);                                   /* the square: each cross product once, doubled, plus the squares (about half the multiplies) */
    for (int i = 0; i < TL; i++) {
        u64 c = 0;
        for (int j = i + 1; j < TL; j++) { u128 t = (u128)s[i] * s[j] + P[i + j] + c; P[i + j] = (u64)t; c = (u64)(t >> 64); }
        P[i + TL] = c;
    }
    { u64 cy = 0; for (int k = 0; k < 2 * TL; k++) { u64 w = P[k]; P[k] = (w << 1) | cy; cy = w >> 63; } }
    { u64 c = 0; for (int i = 0; i < TL; i++) { u128 t = (u128)s[i] * s[i] + P[2 * i] + c; P[2 * i] = (u64)t; u128 t2 = (u128)P[2 * i + 1] + (u64)(t >> 64); P[2 * i + 1] = (u64)t2; c = (u64)(t2 >> 64); } }
    u64 lo[TL], hi[TL];
    for (int i = 0; i < TL; i++) { lo[i] = P[i]; }
    lo[66] &= TOPMASK;
    for (int i = 0; i < TL; i++) { u64 w = P[66 + i] >> 29; if (67 + i < 2 * TL) w |= P[67 + i] << 35; hi[i] = w; }
    addmod(s, lo, hi);
    u64 m2[TL]; memset(m2, 0xff, sizeof m2); m2[66] = TOPMASK; m2[0] = ~2ULL;       /* M - 2 */
    addmod(s, s, m2);
}
int ae4_tower_zero(const u64 s[TL]) { for (int i = 0; i < TL; i++) if (s[i]) return 0; return 1; }

/* -------------------------------------------------------------- the mix */

typedef struct { ae4_xi_t x; u64 s[TL]; } mix_t;
static void mix_word(mix_t *u, const uint8_t *q, size_t n) {         /* up to 128 bytes into the low limbs of a */
    u64 w[NL]; memset(w, 0, sizeof w);
    for (size_t k = 0; k < n; k++) w[k / 8] |= (u64)q[k] << (8 * (k % 8));
    u64 one[NL] = {1}; add_n(w, w, one, NL);
    add_n(u->x.a, u->x.a, w, NL);
    ae4_fire(&u->x);
    u64 t[TL];
    memset(t, 0, sizeof t); memcpy(t, u->x.a, sizeof u->x.a); addmod(u->s, u->s, t);
    memset(t, 0, sizeof t); memcpy(t, u->x.b, sizeof u->x.b); addmod(u->s, u->s, t);
    ae4_tower(u->s);
    ae4_fire(&u->x);
}
static void mix_in(mix_t *u, const uint8_t *q, size_t n) { for (size_t o = 0; o < n; o += 128) mix_word(u, q + o, n - o < 128 ? n - o : 128); }
static void mix_len(mix_t *u, size_t n) { uint8_t l[8]; for (int k = 0; k < 8; k++) l[k] = (uint8_t)((uint64_t)n >> (8 * k)); mix_word(u, l, 8); }

void ae4_mix(const void *key, size_t klen, const void *a, size_t alen, const void *b, size_t blen, uint8_t *out, size_t olen) {
    mix_t u; memset(&u, 0, sizeof u);
    u.x.a[0] = 1;
    for (int i = 0; i < 3; i++) ae4_fire(&u.x);                      /* (1,0) -> (3,2): L2 = 3 */
    u.s[0] = u.x.a[0]; u.x.a[0] = 1; u.x.b[0] = 0;
    mix_len(&u, klen); mix_in(&u, key, klen);
    mix_in(&u, a, alen); mix_in(&u, b, blen);
    mix_len(&u, alen + blen);
    for (size_t o = 0; o < olen; o += 32) {
        ae4_fire(&u.x);
        u64 t[TL]; memset(t, 0, sizeof t); memcpy(t, u.x.a, sizeof u.x.a); addmod(u.s, u.s, t);
        ae4_tower(u.s);
        for (size_t k = 0; k < 32 && o + k < olen; k++) out[o + k] = (uint8_t)(u.s[k / 8] >> (8 * (k % 8)));
    }
}
