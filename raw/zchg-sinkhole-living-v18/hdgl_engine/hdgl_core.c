/* hdgl_core.c - see hdgl_core.h. C11, no allocation. */
#include "hdgl_core.h"
#include <assert.h>
#include <string.h>

/* x mod 2^61-1 for x < 2^122, by folding: 2^61 = 1 (mod p). No division. */
static inline uint64_t red61(__uint128_t x) {
    uint64_t r = (uint64_t)(x & HDGL_MERSENNE_61) + (uint64_t)(x >> 61);
    r = (r & HDGL_MERSENNE_61) + (r >> 61);
    return r >= HDGL_MERSENNE_61 ? r - HDGL_MERSENNE_61 : r;
}

uint64_t hdgl_mod_pow61(uint64_t base, uint64_t exp) {
    uint64_t out = 1ULL;
    for (base %= HDGL_MERSENNE_61; exp; exp >>= 1ULL) {
        if (exp & 1ULL) out = red61((__uint128_t)out * base);
        base = red61((__uint128_t)base * base);
    }
    return out;
}

int64_t hdgl_norm_phi(const hdgl_xi_t *st) { return (st->b * st->b) + (st->a * st->b) - (st->a * st->a); }
int64_t hdgl_norm_e(const hdgl_xi_t *st)   { return (st->a * st->a) + (st->a * st->b) + (st->b * st->b); }

bool hdgl_oracle_collapse(const hdgl_xi_t *st, int64_t exp_e) {
    int64_t np = hdgl_norm_phi(st), ne = hdgl_norm_e(st);
    return (np == 1 || np == -1) && ne == exp_e && (ne - np) == 2 * st->a * st->a;
}

void hdgl_fire_step(hdgl_xi_t *st) { int64_t na = st->a + st->b; st->b = st->a; st->a = na; }
void hdgl_unstep(hdgl_xi_t *st)    { int64_t pb = st->a - st->b; st->a = st->b; st->b = pb; }

uint64_t hdgl_payload_mix(const void *payload, size_t words) {
    /* word i (u32) times the golden Q0.64 phase (i+1)*floor(2^64/phi), all
     * mod 2^61-1. Every coefficient is nonzero mod the prime, so changing
     * any single word, or any bit of it, always changes the sum. */
    static uint64_t coef[64];
    static int ready;
    if (!ready) {
        for (size_t i = 0; i < 64; i++) {
            coef[i] = (uint64_t)(((__uint128_t)(i + 1) * 0x9E3779B97F4A7C15ULL) % HDGL_MERSENNE_61);
            if (coef[i] == 0) coef[i] = 1;
        }
        ready = 1;
    }
    const uint8_t *p = payload;
    __uint128_t acc = 0;                       /* 64 words of < 2^93 each: no overflow */
    for (size_t i = 0; i < words && i < 64; i++) {
        uint32_t w;
        memcpy(&w, p + 4 * i, 4);
        acc += (__uint128_t)w * coef[i];
    }
    return red61(acc);
}

uint64_t hdgl_trace_next(uint64_t s) {
    return red61((__uint128_t)s * s + HDGL_MERSENNE_61 - 2ULL);
}
uint64_t hdgl_trace_prev(uint64_t s) {
    return hdgl_mod_pow61((s + 2ULL) % HDGL_MERSENNE_61, HDGL_P61_SQRT_EXP);
}

void hdgl_air_unstep(hdgl_xi_t *st) {
    int64_t pa = st->a + st->b, pb = st->a + (2 * st->b);
    st->a = pa;
    st->b = pb;
    st->s = hdgl_trace_prev(st->s);
}

uint8_t hdgl_psi_atom_index(const hdgl_xi_t *st) {
    uint64_t th = ((uint64_t)st->a * 0x9E3779B97F4A7C15ULL) + ((uint64_t)st->b * 0x3C6EF372FE94F82AULL);
    return (uint8_t)(((__uint128_t)th * HDGL_ATOMS) >> 64);
}

size_t hdgl_pack_batch(uint8_t *dst, size_t cap, const hdgl_xi_t *pts, const uint8_t *modes,
                       const hdgl_ladder_tick_t *ticks, size_t n) {
    size_t off = 0;
    for (size_t i = 0; i < n; ++i) {
        size_t need = sizeof(hdgl_coord_header_t) + (modes[i] == HDGL_MODE_FULL7 ? sizeof(hdgl_ladder_tick_t) : 0);
        if (off + need > cap) break;
        hdgl_coord_header_t hdr = { (int32_t)pts[i].a, (int32_t)pts[i].b,
                                    (pts[i].s & HDGL_MERSENNE_61) | ((uint64_t)(modes[i] & 7U) << 61) };
        memcpy(dst + off, &hdr, sizeof hdr);
        off += sizeof hdr;
        if (modes[i] == HDGL_MODE_FULL7) { memcpy(dst + off, &ticks[i], sizeof ticks[i]); off += sizeof ticks[i]; }
    }
    return off;
}

size_t hdgl_pack_batch_ex(uint8_t *dst, size_t cap, const hdgl_xi_t *pts, const uint8_t *modes,
                          const hdgl_ladder_tick_t *ticks, const uint32_t *refs, size_t n) {
    size_t off = 0;
    for (size_t i = 0; i < n; ++i) {
        size_t extra = modes[i] == HDGL_MODE_FULL7 ? sizeof(hdgl_ladder_tick_t)
                     : (modes[i] == HDGL_MODE_SPARSE || modes[i] == HDGL_MODE_DUAL) ? 4u : 0u;
        if (off + sizeof(hdgl_coord_header_t) + extra > cap) break;
        hdgl_coord_header_t hdr = { (int32_t)pts[i].a, (int32_t)pts[i].b,
                                    (pts[i].s & HDGL_MERSENNE_61) | ((uint64_t)(modes[i] & 7U) << 61) };
        memcpy(dst + off, &hdr, sizeof hdr);
        off += sizeof hdr;
        if (modes[i] == HDGL_MODE_FULL7) memcpy(dst + off, &ticks[i], extra);
        else if (extra) memcpy(dst + off, &refs[i], extra);
        off += extra;
    }
    return off;
}

uint32_t hdgl_epoch_gap(uint64_t last, uint64_t s, uint32_t window) {
    uint64_t cur = last;
    for (uint32_t d = 1; d <= window; d++) {
        uint64_t nxt = hdgl_trace_next(cur);
        uint64_t back = hdgl_trace_prev(nxt);                 /* Yin^-1 */
        if (back != cur && back != HDGL_MERSENNE_61 - cur) return 0;
        if (nxt == s) return d;
        cur = nxt;
    }
    return 0;
}

long hdgl_unpack_batch(const uint8_t *src, size_t len, hdgl_xi_t *pts, uint8_t *modes,
                       hdgl_ladder_tick_t *ticks, uint32_t *refs, size_t max) {
    size_t off = 0, n = 0;
    while (off < len && n < max) {
        if (off + sizeof(hdgl_coord_header_t) > len) return -(long)(n + 1);
        hdgl_coord_header_t hdr;
        memcpy(&hdr, src + off, sizeof hdr);
        off += sizeof hdr;
        hdgl_xi_t st = { hdr.a, hdr.b, hdr.s_and_mode & HDGL_MERSENNE_61 };
        uint8_t mode = (uint8_t)(hdr.s_and_mode >> 61);
        if (!hdgl_oracle_collapse(&st, hdgl_norm_e(&st))) return -(long)(n + 1);   /* ORACLE gate */
        if (mode == HDGL_MODE_FULL7) {
            if (off + sizeof(hdgl_ladder_tick_t) > len) return -(long)(n + 1);
            memcpy(&ticks[n], src + off, sizeof ticks[n]);
            off += sizeof ticks[n];
        } else if (mode == HDGL_MODE_SPARSE || mode == HDGL_MODE_DUAL) {
            if (off + 4u > len) return -(long)(n + 1);
            memcpy(&refs[n], src + off, 4u);
            off += 4u;
        }
        pts[n] = st; modes[n] = mode; n++;
    }
    if (off != len) return -(long)(n + 1);       /* bytes left over: a mode was corrupted */
    return (long)n;
}

/* Unit orbit inside int32: (F(n+1), F(n)) for n = -45..45, and its
 * negation. F(-n) = (-1)^(n+1) F(n), so the negative side alternates. */
#define ORBIT_HALF 45
static int64_t fib_signed(int n) {
    int m = n < 0 ? -n : n;
    int64_t a = 0, b = 1;
    for (int i = 0; i < m; i++) { int64_t t = a + b; a = b; b = t; }
    if (n < 0 && (m % 2 == 0)) a = -a;
    return a;
}
size_t hdgl_orbit_count(void) { return 2u * (2u * ORBIT_HALF + 1u); }
bool hdgl_orbit_point(size_t k, hdgl_xi_t *out) {
    if (k >= hdgl_orbit_count()) return false;
    int sign = k % 2 ? -1 : 1;
    int n = (int)(k / 2) - ORBIT_HALF;
    out->a = sign * fib_signed(n + 1);
    out->b = sign * fib_signed(n);
    out->s = 0;
    return true;
}
long hdgl_orbit_index(const hdgl_xi_t *st) {
    for (size_t k = 0; k < hdgl_orbit_count(); k++) {
        hdgl_xi_t p; hdgl_orbit_point(k, &p);
        if (p.a == st->a && p.b == st->b) return (long)k;
    }
    return -1;
}

void run_hdgl_self_verification(void) {
    /* 1. Struct packing */
    assert(sizeof(hdgl_coord_header_t) == 16);
    assert(sizeof(hdgl_ladder_tick_t) == 56);

    /* 2. STEP and Cassini parity */
    hdgl_xi_t state = {1, 1, 3};
    assert(hdgl_norm_phi(&state) == 1);
    assert(hdgl_norm_e(&state) - hdgl_norm_phi(&state) == 2 * state.a * state.a);
    hdgl_fire_step(&state);
    assert(state.a == 2 && state.b == 1);
    assert(hdgl_norm_phi(&state) == -1);
    assert(hdgl_oracle_collapse(&state, hdgl_norm_e(&state)) == true);

    /* 3. Single-bit corruption rejected by the ORACLE gate */
    hdgl_xi_t corrupted = state;
    corrupted.a ^= 1;
    assert(hdgl_oracle_collapse(&corrupted, hdgl_norm_e(&state)) == false);

    /* 4. Yin^-1 epoch rewind */
    uint64_t s_prev = 123456789ULL;
    uint64_t s_curr = (uint64_t)((((__uint128_t)s_prev * s_prev) + HDGL_MERSENNE_61 - 2ULL) % HDGL_MERSENNE_61);
    uint64_t recovered = hdgl_mod_pow61((s_curr + 2ULL) % HDGL_MERSENNE_61, HDGL_P61_SQRT_EXP);
    assert(recovered == s_prev || recovered == (HDGL_MERSENNE_61 - s_prev));

    /* 5. Q0.64 phase -> atom stays in [0, 84] across the sign boundary */
    for (int32_t a = -512; a <= 512; ++a) {
        hdgl_xi_t probe = {a, -a + 1, 1};
        uint8_t atom = hdgl_psi_atom_index(&probe);
        assert(atom < 85);
    }

    /* the epoch chain: gap of 1 and 5, both rewound by Yin^-1 */
    uint64_t e0 = 3, e1 = hdgl_trace_next(e0), e5 = e1;
    for (int i = 0; i < 4; i++) e5 = hdgl_trace_next(e5);
    assert(hdgl_epoch_gap(e0, e1, 8) == 1 && hdgl_epoch_gap(e0, e5, 8) == 5 && hdgl_epoch_gap(e0, 12345, 8) == 0);

    /* the orbit table: every point passes the gate and maps back to itself */
    for (size_t k = 0; k < hdgl_orbit_count(); k++) {
        hdgl_xi_t p; assert(hdgl_orbit_point(k, &p));
        assert(p.a >= INT32_MIN && p.a <= INT32_MAX && p.b >= INT32_MIN && p.b <= INT32_MAX);
        assert(hdgl_oracle_collapse(&p, hdgl_norm_e(&p)));
        assert(hdgl_orbit_index(&p) == (long)k);
    }
}
