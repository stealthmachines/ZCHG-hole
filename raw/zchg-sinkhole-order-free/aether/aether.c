/* aether.c - see aether.h */
#include "aether.h"
#include "total.h"
#include <math.h>
#include <string.h>

#define P61 ((1ULL << 61) - 1ULL)
#define PI2 (8.0 * atan(1.0))

/* ------------------------------------------------------------ constants */

uint64_t ae_phi_q64(void) {                       /* F_92 / F_93 -> 1/phi, scaled by 2^64 */
    uint64_t a = 0, b = 1;
    for (int i = 0; i < 92; i++) { uint64_t t = a + b; a = b; b = t; }      /* (F_92, F_93) */
    return (uint64_t)(((__uint128_t)a << 64) / b);
}
uint64_t ae_unit_q64(void) { return ae_phi_q64() * 2; }

double ae_phi(void) {                              /* AXIOM: Omega <- 1 + 1/Omega */
    double w = 1.0;
    for (int i = 0; i < 80; i++) w = 1.0 + 1.0 / w;
    return w;
}
double ae_golden_angle(void) { return PI2 * (2.0 - ae_phi()); }

/* ----------------------------------------------------------- operators */

static inline uint64_t red61(__uint128_t x) {
    uint64_t r = (uint64_t)(x & P61) + (uint64_t)(x >> 61);
    r = (r & P61) + (r >> 61);
    return r >= P61 ? r - P61 : r;
}
static uint64_t pow61(uint64_t base, uint64_t e) {
    uint64_t out = 1;
    base %= P61;
    for (; e; e >>= 1) {
        if (e & 1) out = red61((__uint128_t)out * base);
        base = red61((__uint128_t)base * base);
    }
    return out;
}

void ae_fire(ae_xi_t *x) { uint64_t na = x->a + x->b; x->b = x->a; x->a = na; }
void ae_water(ae_xi_t *x) { uint64_t pb = x->a - x->b; x->a = x->b; x->b = pb; }
void ae_air(ae_xi_t *x) {
    uint64_t na = 2 * x->a - x->b, nb = x->b - x->a;
    x->a = na; x->b = nb;
    x->s = red61((__uint128_t)x->s * x->s + P61 - 2ULL);
}
void ae_air_unstep(ae_xi_t *x) {                   /* the ring exactly; s up to its sign (s^2 - 2 is even in s) */
    uint64_t pa = x->a + x->b, pb = x->a + 2 * x->b;
    x->a = pa; x->b = pb;
    x->s = pow61((x->s + 2ULL) % P61, 1ULL << 59);
}
uint64_t ae_norm_phi(const ae_xi_t *x) { return x->b * x->b + x->a * x->b - x->a * x->a; }
uint64_t ae_norm_e(const ae_xi_t *x) { return x->a * x->a + x->a * x->b + x->b * x->b; }
bool ae_trinity(const ae_xi_t *x) { uint64_t n = ae_norm_phi(x); return n == 1 || n == ~0ULL; }
bool ae_oracle(const ae_xi_t *x, uint64_t expected_e) { return ae_trinity(x) && ae_norm_e(x) == expected_e; }
uint64_t ae_theta(const ae_xi_t *x) { return x->a * ae_phi_q64() + x->b * ae_unit_q64(); }
double ae_theta_rad(uint64_t t) { return (double)t * (PI2 / 18446744073709551616.0); }

void ae_unit(ae_xi_t *x) {
    x->a = 1; x->b = 0;
    for (int i = 0; i < 3; i++) ae_fire(x);       /* (1,0) -> (1,1) -> (2,1) -> (3,2) */
    x->s = x->a;                                   /* the Lucas number 3, read off the ring */
    x->a = 1; x->b = 0;
}

/* ---------------------------------------------------------------- ring */

void ae_ring_reset(ae_ring_t *r) { r->A = 0; r->B = 1; }
void ae_ring_advance(ae_ring_t *r) { uint64_t t = r->A + r->B; r->A = r->B; r->B = t; }
int ae_ring_index(const ae_ring_t *r) {
    uint64_t A = r->A, B = r->B;
    if (A == 0 && B == 0) return AE_RING_ORIGIN;                  /* X = 0 is a state of the ring, not an error */
    for (int k = 0; k <= 93; k++) {
        if (A == 0 && B == 1) return k;
        if (A > B) return -1;
        uint64_t nA = B - A; B = A; A = nA;
    }
    return -1;
}
double ae_ring_power(const ae_ring_t *r) { return (double)r->A * ae_phi() + (double)(r->B - r->A); }
double ae_ring_echo(const ae_ring_t *r) { return t_inv_d(ae_ring_power(r)); }
double ae_ring_angle(const ae_ring_t *r) { int k = ae_ring_index(r); return k == AE_RING_ORIGIN ? 0.0 : (double)k * ae_golden_angle(); }

/* ----------------------------------------------------------------- mix */

typedef struct { uint64_t a, b, s; } mix_t;
static void mix_absorb(mix_t *u, const uint8_t *q, size_t n) {
    for (size_t o = 0; o < n; o += 4) {
        uint64_t w = 0;
        for (size_t k = 0; k < 4 && o + k < n; k++) w += (uint64_t)q[o + k] << (8 * k);
        u->a += w + 1;
        uint64_t na = u->a + u->b; u->b = u->a; u->a = na;
        u->s = (u->s + (u->a & P61) + (u->b & P61)) % P61;
        u->s = red61((__uint128_t)u->s * u->s + P61 - 2ULL);
        na = u->a + u->b; u->b = u->a; u->a = na;
    }
}
static void mix_len(mix_t *u, size_t n) { uint8_t l[8]; for (int k = 0; k < 8; k++) l[k] = (uint8_t)((uint64_t)n >> (8 * k)); mix_absorb(u, l, 8); }

void ae_mix(const void *key, size_t klen, const void *a, size_t alen, const void *b, size_t blen, uint8_t *out, size_t olen) {
    mix_t u = { 1, 0, 3 };
    mix_len(&u, klen); mix_absorb(&u, key, klen);
    mix_absorb(&u, a, alen); mix_absorb(&u, b, blen);
    mix_len(&u, alen + blen);
    for (size_t o = 0; o < olen; o += 7) {
        uint64_t na = u.a + u.b; u.b = u.a; u.a = na;
        u.s = (u.s + (u.a & P61)) % P61;
        u.s = red61((__uint128_t)u.s * u.s + P61 - 2ULL);
        for (size_t k = 0; k < 7 && o + k < olen; k++) out[o + k] = (uint8_t)(u.s >> (8 * k));
    }
}

/* ---------------------------------------------------------------- link */

static double g_cos[AE_S][AE_M], g_sin[AE_S][AE_M], g_amp[AE_R], g_a0, g_gold;
static bool g_ready;

static void tables(void) {
    if (g_ready) return;
    for (int j = 0; j < AE_S; j++)
        for (int m = 0; m < AE_M; m++) { double w = PI2 * (j + 1) * m / AE_M; g_cos[j][m] = cos(w); g_sin[j][m] = sin(w); }
    double phi = ae_phi();
    double mean = 0;
    for (int r = 0; r < AE_R; r++) { g_amp[r] = pow(phi, -r); mean += g_amp[r] * g_amp[r]; }
    mean /= AE_R;
    g_a0 = 127.0 / (4.0 * sqrt(AE_S * mean / 2.0));         /* 4 sigma of the summed wave inside a byte */
    g_gold = ae_golden_angle();
    g_ready = true;
}

static void step_frame(ae_xi_t *x, int dir) {
    for (int i = 0; i < AE_WAVES * AE_S; i++) { if (dir > 0) ae_fire(x); else ae_water(x); }
}

static void refs(const ae_xi_t *start, double ref[AE_WAVES][AE_S]) {
    ae_xi_t y = *start;
    for (int w = 0; w < AE_WAVES; w++)
        for (int j = 0; j < AE_S; j++) { ref[w][j] = ae_theta_rad(ae_theta(&y)); ae_fire(&y); }
}

void ae_link_init(ae_link_t *l, const void *secret, size_t slen, uint64_t nonce) {
    tables();
    uint8_t nb[8], k[40];
    for (int i = 0; i < 8; i++) nb[i] = (uint8_t)(nonce >> (8 * i));
    ae_mix(secret, slen, "aether", 6, nb, 8, k, 40);
    memcpy(l->key, k, 32);
    ae_unit(&l->xi);
    int pos = 2 + k[32] % 64;                                 /* orbit position: (F_{k+1}, F_k) */
    for (int i = 0; i < pos; i++) ae_fire(&l->xi);
    uint64_t sw = 0; for (int i = 0; i < 8; i++) sw |= (uint64_t)k[32 + i] << (8 * i);
    l->xi.s = sw % P61;
    l->frames = l->swept = l->refused = l->repeats = 0;
}

static void synth(const double *ref, double vshift, const unsigned *pv, int8_t *x) {
    double acc[AE_M];
    for (int m = 0; m < AE_M; m++) acc[m] = 0;
    for (int j = 0; j < AE_S; j++) {
        unsigned p = pv[j] & 31, r = pv[j] >> 5;
        double th = ref[j] + vshift * (j + 1) + PI2 * p / AE_L, amp = g_a0 * g_amp[r];
        double c = amp * cos(th), s = amp * sin(th);          /* amp * cos(w m + th) = c cos(w m) - s sin(w m) */
        for (int m = 0; m < AE_M; m++) acc[m] += c * g_cos[j][m] - s * g_sin[j][m];
    }
    for (int m = 0; m < AE_M; m++) { double v = floor(acc[m] + 0.5); x[m] = (int8_t)(v > 127 ? 127 : v < -127 ? -127 : v); }
}

static void analyse(const double *ref, double vshift, const int8_t *x, unsigned *pv) {
    for (int j = 0; j < AE_S; j++) {
        double c = 0, s = 0;
        for (int m = 0; m < AE_M; m++) { c += x[m] * g_cos[j][m]; s += x[m] * g_sin[j][m]; }
        c *= 2.0 / AE_M; s *= 2.0 / AE_M;                      /* c = A cos th, s = -A sin th */
        double th = atan2(-s, c) - ref[j] - vshift * (j + 1);
        double u = th / PI2; u -= floor(u);
        unsigned p = (unsigned)floor(u * AE_L + 0.5) % AE_L;
        double amp = hypot(c, s) / g_a0;
        int r = amp < 1e-9 ? AE_R - 1 : (int)floor(-log(amp) / log(ae_phi()) + 0.5);
        if (r < 0) r = 0;
        if (r > AE_R - 1) r = AE_R - 1;
        pv[j] = p | (unsigned)r << 5;
    }
}

static uint32_t get_bits(const uint8_t *p, size_t at, int n) { uint32_t v = 0; for (int i = 0; i < n; i++) v |= (uint32_t)((p[(at + i) >> 3] >> ((at + i) & 7)) & 1) << i; return v; }
static void put_bits(uint8_t *p, size_t at, int n, uint32_t v) { for (int i = 0; i < n; i++) { if ((v >> i) & 1) p[(at + i) >> 3] |= (uint8_t)(1 << ((at + i) & 7)); } }

static void tag_of(const ae_link_t *l, const uint8_t *hdr, size_t hl, const uint8_t *body, size_t bl, uint64_t theta, uint8_t t[4]) {
    uint8_t buf[AE_HDR + 8];
    memcpy(buf, hdr, hl);
    for (int i = 0; i < 8; i++) buf[hl + i] = (uint8_t)(theta >> (8 * i));
    ae_mix(l->key, 32, buf, hl + 8, body, bl, t, 4);
}

size_t ae_send(ae_link_t *l, const uint8_t *data, size_t n, uint8_t *frame) {
    if (n == 0) return 0;
    if (n > AE_PAY_MAX) n = AE_PAY_MAX;
    int waves = (int)((n * 8 + AE_BITS - 1) / AE_BITS);
    static uint8_t bits[AE_PAY_MAX + 8];
    memset(bits, 0, sizeof bits);
    memcpy(bits, data, n);
    double ref[AE_WAVES][AE_S];
    refs(&l->xi, ref);
    uint8_t *h = frame, *body = frame + AE_HDR;
    uint16_t hint = (uint16_t)(ae_theta(&l->xi) >> 48);
    h[0] = (uint8_t)hint; h[1] = (uint8_t)(hint >> 8); h[2] = (uint8_t)waves; h[3] = (uint8_t)n; h[4] = (uint8_t)(n >> 8);
    memset(h + 5, 0, AE_WAVES / 2);
    for (int w = 0; w < waves; w++) {
        unsigned pv[AE_S], back[AE_S];
        for (int j = 0; j < AE_S; j++) pv[j] = get_bits(bits, (size_t)(w * AE_S + j) * 7, 7);
        int v;
        for (v = 0; v < AE_VARIANTS; v++) {                         /* the first spread whose rounded wave reads back exactly */
            synth(ref[w], g_gold * v, pv, (int8_t *)body + w * AE_M);
            analyse(ref[w], g_gold * v, (const int8_t *)body + w * AE_M, back);
            if (!memcmp(pv, back, sizeof pv)) break;
        }
        if (v == AE_VARIANTS) v = AE_VARIANTS - 1;
        h[5 + w / 2] |= (uint8_t)(v << (4 * (w & 1)));
    }
    uint8_t t[4];
    tag_of(l, h, 5 + AE_WAVES / 2, body, (size_t)waves * AE_M, ae_theta(&l->xi), t);
    memcpy(h + 5 + AE_WAVES / 2, t, 4);
    step_frame(&l->xi, +1);
    l->frames++;
    return AE_HDR + (size_t)waves * AE_M;
}

int ae_recv(ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data) {
    if (flen < AE_HDR + AE_M) return -1;
    int waves = frame[2];
    size_t n = frame[3] | (size_t)frame[4] << 8;
    if (waves < 1 || waves > AE_WAVES || flen != AE_HDR + (size_t)waves * AE_M || n > AE_PAY_MAX) return -1;
    uint16_t hint = (uint16_t)(frame[0] | frame[1] << 8);
    const uint8_t *body = frame + AE_HDR;
    /* find the state: here, then up to 16 frames ahead (lost frames), then up to 16 back (a repeat) */
    ae_xi_t cand = l->xi;
    int found = 0, where = 0;
    for (int d = 0; d <= 32 && !found; d++) {
        if (d == 0) cand = l->xi;
        else if (d <= 16) { step_frame(&cand, +1); }
        else { if (d == 17) cand = l->xi; step_frame(&cand, -1); }
        if ((uint16_t)(ae_theta(&cand) >> 48) != hint) continue;
        uint8_t t[4];
        tag_of(l, frame, 5 + AE_WAVES / 2, body, (size_t)waves * AE_M, ae_theta(&cand), t);
        if (memcmp(t, frame + 5 + AE_WAVES / 2, 4) == 0 && ae_trinity(&cand)) { found = 1; where = d <= 16 ? d : -(d - 16); }
    }
    if (!found) { l->refused++; return -1; }
    if (where < 0) { l->repeats++; return -2; }
    double ref[AE_WAVES][AE_S];
    refs(&cand, ref);
    static uint8_t bits[AE_PAY_MAX + 8];
    memset(bits, 0, sizeof bits);
    for (int w = 0; w < waves; w++) {
        unsigned pv[AE_S];
        int v = (frame[5 + w / 2] >> (4 * (w & 1))) & 15;
        analyse(ref[w], g_gold * v, (const int8_t *)body + w * AE_M, pv);
        for (int j = 0; j < AE_S; j++) put_bits(bits, (size_t)(w * AE_S + j) * 7, 7, pv[j]);
    }
    memcpy(data, bits, n);
    step_frame(&cand, +1);
    l->xi = cand;
    l->swept += (uint64_t)where;
    l->frames++;
    return (int)n;
}
