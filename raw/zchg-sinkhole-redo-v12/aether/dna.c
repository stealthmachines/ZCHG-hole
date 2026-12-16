/* dna.c - see dna.h */
#include "dna.h"
#include "aether.h"
#include <stdlib.h>
#include <string.h>

#define P61 ((1ULL << 61) - 1ULL)

int dna_init(dna_t *d, int journaling) {
    memset(d, 0, sizeof *d);
    d->tab = calloc((size_t)1 << DNA_BITS, sizeof *d->tab);
    d->journaling = journaling;
    if (journaling) d->jr = malloc(DNA_JOURNAL * sizeof *d->jr);
    return d->tab && (!journaling || d->jr) ? 0 : -1;
}
void dna_free(dna_t *d) { free(d->tab); free(d->jr); d->tab = NULL; d->jr = NULL; }

/* the address of the current history: the ring folded, the tower squared */
static void address(const dna_t *d, uint32_t *idx, uint16_t *chk) {
    ae_xi_t x; ae_unit(&x);
    for (int i = 0; i < DNA_ORDER; i++) {
        x.a += d->hist[i] + 1; ae_fire(&x);
        x.s = (x.s + (x.a & P61)) % P61; ae_air(&x);
    }
    *idx = (uint32_t)(x.s & (((uint64_t)1 << DNA_BITS) - 1));
    *chk = (uint16_t)(x.s >> DNA_BITS);
}

static int predict(const dna_t *d, uint8_t *b) {
    uint32_t i; uint16_t c; address(d, &i, &c);
    const dna_e *e = &d->tab[i];
    if (e->state && e->chk == c) { *b = e->byte; return 1; }
    return 0;
}

static void learn(dna_t *d, uint8_t b) {                       /* MINE_INVARIANTS, then verify */
    uint32_t i; uint16_t c; address(d, &i, &c);
    dna_e *e = &d->tab[i];
    if (d->journaling && d->jn < DNA_JOURNAL) { d->jr[d->jn].idx = i; d->jr[d->jn].old = *e; d->jn++; }
    if (e->state && e->chk == c) {
        if (e->byte == b) { if (e->state == 1) d->verified++; e->state = 2; }
        else { e->byte = b; e->state = 1; d->refuted++; }
    } else { e->byte = b; e->chk = c; e->state = 1; }
    memmove(d->hist, d->hist + 1, DNA_ORDER - 1); d->hist[DNA_ORDER - 1] = b;
}

void dna_commit(dna_t *d) { d->jn = 0; memcpy(d->hist0, d->hist, DNA_ORDER); }
void dna_rollback(dna_t *d) { while (d->jn) { d->jn--; d->tab[d->jr[d->jn].idx] = d->jr[d->jn].old; } memcpy(d->hist, d->hist0, DNA_ORDER); }

int dna_encode(dna_t *d, const uint8_t *in, size_t n, uint16_t *sym, int max, size_t *used) {
    size_t i = 0; int ns = 0, run = 0;
    while (i < n && ns < max - 1) {
        uint8_t p;
        if (predict(d, &p) && p == in[i]) { learn(d, in[i]); i++; if (++run == 255) { sym[ns++] = (uint16_t)(0x100 | run); run = 0; d->runs++; } d->hits++; continue; }
        if (run) { sym[ns++] = (uint16_t)(0x100 | run); run = 0; d->runs++; }
        if (ns >= max - 1) break;
        sym[ns++] = in[i]; learn(d, in[i]); i++; d->literals++;
    }
    if (run) { sym[ns++] = (uint16_t)(0x100 | run); d->runs++; }
    *used = i;
    return ns;
}

long dna_decode(dna_t *d, const uint16_t *sym, int m, uint8_t *out) {
    long o = 0;
    for (int k = 0; k < m; k++) {
        if (sym[k] & 0x100) {
            int r = sym[k] & 255; if (!r) continue;                      /* a run of 0 is the padding of a dense step */
            for (int j = 0; j < r; j++) { uint8_t p; if (!predict(d, &p)) return -1; out[o++] = p; learn(d, p); }
        } else { out[o++] = (uint8_t)sym[k]; learn(d, (uint8_t)sym[k]); }
    }
    return o;
}
