/* spiral8.c - see spiral8.h */
#include "spiral8.h"
#include <math.h>
#include <string.h>

#define PI2 (8.0 * atan(1.0))
#define LV 128
#define RMAX 120.0

static void steps(ae_xi_t *x, int dir) { for (int i = 0; i < S8_BODY; i++) { if (dir > 0) ae_fire(x); else ae_water(x); } }

/* reference angle of octave k, step t, strand sgn (+1 / -1) */

static void tables(const ae_xi_t *start, double *ref) {         /* ref[(k*STEPS + t)*2 + strand] */
    ae_xi_t y = *start;
    double G = ae_golden_angle(), turn = PI2 * (ae_phi() - 1.0);
    for (int k = 0; k < S8_OCT; k++)
        for (int t = 0; t < S8_STEPS; t++)
            for (int s = 0; s < 2; s++) {
                double th = ae_theta_rad(ae_theta(&y));
                ref[(k * S8_STEPS + t) * 2 + s] = th + turn * k + (s ? -1 : 1) * k * G;
                ae_fire(&y); ae_fire(&y);
            }
}

static unsigned getb(const uint8_t *q, size_t at) { unsigned v = 0; for (int i = 0; i < S8_SYMBITS; i++) v |= (unsigned)((q[(at + i) >> 3] >> ((at + i) & 7)) & 1) << i; return v; }
static void putb(uint8_t *q, size_t at, unsigned v) { for (int i = 0; i < S8_SYMBITS; i++) if ((v >> i) & 1) q[(at + i) >> 3] |= (uint8_t)(1 << ((at + i) & 7)); }

static int8_t clip8(double v) { v = floor(v + 0.5); return (int8_t)(v > 127 ? 127 : v < -127 ? -127 : v); }

static void tag(const ae_link_t *l, const uint8_t *h, const uint8_t *body, size_t bl, uint64_t th, uint8_t t[4]) {
    uint8_t b[S8_HDR + 8 - 4];
    memcpy(b, h, 4);
    for (int i = 0; i < 8; i++) b[4 + i] = (uint8_t)(th >> (8 * i));
    ae_mix(l->key, 32, b, 12, body, bl, t, 4);
}

size_t s8_send(ae_link_t *l, const uint8_t *data, size_t n, uint8_t *frame) {
    if (n == 0) return 0;
    if (n > S8_PAY_MAX) n = S8_PAY_MAX;
    double ref[S8_OCT * S8_STEPS * 2];
    tables(&l->xi, ref);
    uint8_t pay[S8_PAY_MAX + 1]; memset(pay, 0, sizeof pay); memcpy(pay, data, n);
    uint16_t hint = (uint16_t)(ae_theta(&l->xi) >> 48);
    frame[0] = (uint8_t)hint; frame[1] = (uint8_t)(hint >> 8); frame[2] = (uint8_t)n; frame[3] = (uint8_t)(n >> 8);
    uint8_t *body = frame + S8_HDR;
    double phi = ae_phi();
    int nsym = (int)((n * 8 + S8_SYMBITS - 1) / S8_SYMBITS); nsym += nsym & 1;      /* whole steps only: a short frame is a short wave */
    size_t blen = (size_t)nsym * 2;
    for (int p = 0; p < nsym; p++) {
        unsigned sym = getb(pay, (size_t)p * S8_SYMBITS);        /* 9 bits: 7 of angle, 2 of radius */
        unsigned a = sym & 127, r = sym >> 7;
        double th = ref[p] + PI2 * a / LV, rad = RMAX * pow(phi, -(double)r);     /* ECHO: p / phi^r */
        int8_t *o = (int8_t *)body + p * 2;
        o[0] = clip8(rad * cos(th)); o[1] = clip8(rad * sin(th));
    }
    uint8_t t[4]; tag(l, frame, body, blen, ae_theta(&l->xi), t);
    memcpy(frame + 4, t, 4);
    steps(&l->xi, +1);
    l->frames++;
    return S8_HDR + blen;
}

int s8_recv(ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data) {
    if (flen < S8_HDR + 4 || flen > S8_FRAME_MAX) return -1;
    size_t n = frame[2] | (size_t)frame[3] << 8;
    if (n > S8_PAY_MAX) return -1;
    int nsym = (int)((n * 8 + S8_SYMBITS - 1) / S8_SYMBITS); nsym += nsym & 1;
    size_t blen = (size_t)nsym * 2;
    if (flen != S8_HDR + blen) return -1;
    uint16_t hint = (uint16_t)(frame[0] | frame[1] << 8);
    const uint8_t *body = frame + S8_HDR;
    ae_xi_t cand = l->xi; int found = 0, where = 0;
    for (int d = 0; d <= 32 && !found; d++) {
        if (d == 0) cand = l->xi;
        else if (d <= 16) steps(&cand, +1);
        else { if (d == 17) cand = l->xi; steps(&cand, -1); }
        if ((uint16_t)(ae_theta(&cand) >> 48) != hint) continue;
        uint8_t t[4]; tag(l, frame, body, blen, ae_theta(&cand), t);
        if (!memcmp(t, frame + 4, 4) && ae_trinity(&cand)) { found = 1; where = d <= 16 ? d : -(d - 16); }
    }
    if (!found) { l->refused++; return -1; }
    if (where < 0) { l->repeats++; return -2; }
    double ref[S8_OCT * S8_STEPS * 2], phi = ae_phi();
    tables(&cand, ref);
    uint8_t pay[S8_PAY_MAX + 1]; memset(pay, 0, sizeof pay);
    for (int p = 0; p < nsym; p++) {
        double x = (int8_t)body[p * 2], y = (int8_t)body[p * 2 + 1];
        double th = atan2(y, x) - ref[p], u = th / PI2; u -= floor(u);
        unsigned a = (unsigned)floor(u * LV + 0.5) % LV;
        double rad = hypot(x, y) / RMAX;
        int r = rad < 1e-9 ? 3 : (int)floor(-log(rad) / log(phi) + 0.5);
        r = r < 0 ? 0 : r > 3 ? 3 : r;
        putb(pay, (size_t)p * S8_SYMBITS, a | (unsigned)r << 7);
    }
    memcpy(data, pay, n);
    steps(&cand, +1);
    l->xi = cand; l->swept += (uint64_t)where; l->frames++;
    return (int)n;
}
