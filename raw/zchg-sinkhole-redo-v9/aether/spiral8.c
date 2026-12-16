/* spiral8.c - see spiral8.h */
#include "spiral8.h"
#include "aether.h"
#include <math.h>
#include <string.h>

#define PI2 (8.0 * atan(1.0))
#define LV 128
#define RMAX 120.0

void s8_link_init(s8_link_t *l, const void *secret, size_t slen, uint64_t nonce) {
    uint8_t nb[8], k[48];
    for (int i = 0; i < 8; i++) nb[i] = (uint8_t)(nonce >> (8 * i));
    ae4_mix(secret, slen, "spiral8", 7, nb, 8, k, 48);
    memset(l, 0, sizeof *l);
    memcpy(l->key, k, 32);
    uint64_t p0 = 0, q0 = 0;
    for (int i = 0; i < 8; i++) { p0 |= (uint64_t)k[32 + i] << (8 * i); q0 |= (uint64_t)k[40 + i] << (8 * i); }
    ae4_start(&l->P, p0 | (1ULL << 63));
    ae4_start(&l->Q, q0 | (1ULL << 63));
}

static void wind_to(s8_link_t *l, ae4_xi_t *q, uint64_t *qc, uint64_t target) {
    while (*qc < target) { ae4_water(q); (*qc)++; }
    while (*qc > target) { ae4_fire(q); (*qc)--; }
    (void)l;
}
void s8_ack(s8_link_t *l) { l->acked++; wind_to(l, &l->Q, &l->qcount, l->acked); }

static void refs(const ae4_xi_t *P, const ae4_xi_t *Q, double *ref, int nsym) {
    uint64_t tp[AE4_L], tq[AE4_L], t[AE4_L];
    ae4_theta(P, tp); ae4_theta(Q, tq); ae4_theta_add(t, tp, tq);
    double G = ae_golden_angle(), turn = PI2 * (ae_phi() - 1.0);
    for (int p = 0; p < nsym; p++) {
        int k = p / (2 * S8_STEPS), s = p & 1;
        ref[p] = PI2 * ae4_digit(t, p) / 4096.0 + turn * k + (s ? -1 : 1) * k * G;
    }
}

static unsigned getb(const uint8_t *q, size_t at) { unsigned v = 0; for (int i = 0; i < S8_SYMBITS; i++) v |= (unsigned)((q[(at + i) >> 3] >> ((at + i) & 7)) & 1) << i; return v; }
static void putb(uint8_t *q, size_t at, unsigned v) { for (int i = 0; i < S8_SYMBITS; i++) if ((v >> i) & 1) q[(at + i) >> 3] |= (uint8_t)(1 << ((at + i) & 7)); }
static int8_t clip8(double v) { v = floor(v + 0.5); return (int8_t)(v > 127 ? 127 : v < -127 ? -127 : v); }

static void tag(const s8_link_t *l, const uint8_t *h, const uint8_t *body, size_t bl, const ae4_xi_t *P, uint8_t t[4]) {
    uint64_t th[AE4_L]; ae4_theta(P, th);
    uint8_t b[14]; memcpy(b, h, 6);
    uint64_t top = ae4_top64(th); for (int i = 0; i < 8; i++) b[6 + i] = (uint8_t)(top >> (8 * i));
    ae4_mix(l->key, 32, b, 14, body, bl, t, 4);
}

static int nsyms_of(size_t n) { int s = (int)((n * 8 + S8_SYMBITS - 1) / S8_SYMBITS); return s + (s & 1); }

size_t s8_send(s8_link_t *l, const uint8_t *data, size_t n, uint8_t *frame) {
    if (n == 0) return 0;
    if (n > S8_PAY_MAX) n = S8_PAY_MAX;
    uint8_t pay[S8_PAY_MAX + 1]; memset(pay, 0, sizeof pay); memcpy(pay, data, n);
    int nsym = nsyms_of(n); size_t blen = (size_t)nsym * 2;
    double ref[S8_SYMS]; refs(&l->P, &l->Q, ref, nsym);
    uint64_t th[AE4_L]; ae4_theta(&l->P, th);
    uint16_t hint = (uint16_t)(ae4_top64(th) >> 48), cnt = (uint16_t)l->acked;
    frame[0] = (uint8_t)hint; frame[1] = (uint8_t)(hint >> 8); frame[2] = (uint8_t)n; frame[3] = (uint8_t)(n >> 8);
    frame[4] = (uint8_t)cnt; frame[5] = (uint8_t)(cnt >> 8);
    uint8_t *body = frame + S8_HDR;
    double phi = ae_phi();
    for (int p = 0; p < nsym; p++) {
        unsigned sym = getb(pay, (size_t)p * S8_SYMBITS), a = sym & 127, r = sym >> 7;
        double th2 = ref[p] + PI2 * a / LV, rad = RMAX * pow(phi, -(double)r);
        body[p * 2] = (uint8_t)clip8(rad * cos(th2)); body[p * 2 + 1] = (uint8_t)clip8(rad * sin(th2));
    }
    uint8_t t[4]; tag(l, frame, body, blen, &l->P, t);
    memcpy(frame + 6, t, 4);
    ae4_fire(&l->P);
    l->frames++;
    return S8_HDR + blen;
}

int s8_recv(s8_link_t *l, const uint8_t *frame, size_t flen, uint8_t *data) {
    if (flen < S8_HDR + 4 || flen > S8_FRAME_MAX) return -1;
    size_t n = frame[2] | (size_t)frame[3] << 8;
    if (n == 0 || n > S8_PAY_MAX) return -1;
    int nsym = nsyms_of(n); size_t blen = (size_t)nsym * 2;
    if (flen != S8_HDR + blen) return -1;
    uint16_t hint = (uint16_t)(frame[0] | frame[1] << 8);
    const uint8_t *body = frame + S8_HDR;
    ae4_xi_t cand = l->P; int found = 0, where = 0;
    for (int d = 0; d <= 32 && !found; d++) {
        if (d == 0) cand = l->P;
        else if (d <= 16) ae4_fire(&cand);
        else { if (d == 17) cand = l->P; ae4_water(&cand); }
        uint64_t th[AE4_L]; ae4_theta(&cand, th);
        if ((uint16_t)(ae4_top64(th) >> 48) != hint) continue;
        uint8_t t[4]; tag(l, frame, body, blen, &cand, t);
        if (!memcmp(t, frame + 6, 4) && ae4_trinity(&cand)) { found = 1; where = d <= 16 ? d : -(d - 16); }
    }
    if (!found) { l->refused++; return -1; }
    if (where < 0) { l->repeats++; return -2; }
    uint16_t cnt = (uint16_t)(frame[4] | frame[5] << 8);
    uint64_t target = l->qcount + (uint64_t)(int64_t)(int16_t)(uint16_t)(cnt - (uint16_t)l->qcount);
    ae4_xi_t Q = l->Q; uint64_t qc = l->qcount; wind_to(l, &Q, &qc, target);
    double ref[S8_SYMS], phi = ae_phi();
    refs(&cand, &Q, ref, nsym);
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
    ae4_fire(&cand);
    l->P = cand; l->Q = Q; l->qcount = qc; l->acked = qc;
    l->swept += (uint64_t)where; l->frames++;
    return (int)n;
}
