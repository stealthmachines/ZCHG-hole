/* dna.c - see dna.h */
#include "dna.h"
#include "ae4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define P61 ((1ULL << 61) - 1ULL)
#define IDXMASK (((uint32_t)1 << DNA_BITS) - 1)
#define MEMO(i, c) ((1ULL << 63) | (uint64_t)(c) << 22 | (uint64_t)(i))

/* the entry's share of the fingerprint: zero for an empty entry, so the table's fingerprint is the xor over the used ones, and it is kept by xor-ing out the old and in the new */
static uint64_t eh(uint32_t i, const dna_e *e) {
    if (!e->state) return 0;
    uint64_t x = ((uint64_t)i << 26) ^ ((uint64_t)e->state << 24) ^ ((uint64_t)e->chk << 8) ^ e->byte;
    x *= 0x9E3779B97F4A7C15ULL; x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ULL; x ^= x >> 32; return x;
}

int dna_init(dna_t *d, int journaling) {
    memset(d, 0, sizeof *d);
    d->tab = calloc((size_t)1 << DNA_BITS, sizeof *d->tab);
    d->nx = calloc((size_t)1 << DNA_BITS, sizeof *d->nx);              /* untouched pages cost nothing: the memo fills only as the genome is walked */
    d->pend = -1; d->journaling = journaling;
    if (journaling) d->jr = malloc(DNA_JOURNAL * sizeof *d->jr);
    return d->tab && d->nx && (!journaling || d->jr) ? 0 : -1;
}
void dna_free(dna_t *d) { free(d->tab); free(d->nx); free(d->jr); d->tab = NULL; d->nx = NULL; d->jr = NULL; }

void dna_reset_history(dna_t *d) { memset(d->hist, 0, DNA_ORDER); memset(d->hist0, 0, DNA_ORDER); d->ca_ok = 0; d->pend = -1; d->jn = 0; }
uint64_t dna_fingerprint(const dna_t *d) { return d->fp; }

/* the address of the current history, on the 4096-bit strand: the history is folded into (a,b) by FIRE,
   theta reads the position, and the base-4096 digits from the top give the slot and its check */
static ae4_xi_t g_start; static int g_have; static uint64_t g_T0[AE4_L], g_C[DNA_ORDER][AE4_L];
static void address(dna_t *d, uint32_t *idx, uint16_t *chk) {
    if (d->ca_ok) { *idx = d->ca_idx; *chk = d->ca_chk; return; }
    if (!g_have) {                                                  /* once: the fold and the read-out are linear, so they are done as a sum of constants */
        ae4_start(&g_start, 3000); ae4_xi_t x = g_start; for (int i = 0; i < DNA_ORDER; i++) ae4_fire(&x); ae4_theta(&x, g_T0);
        for (int i = 0; i < DNA_ORDER; i++) { ae4_xi_t e; memset(&e, 0, sizeof e); e.a[i] = 1; for (int k = i; k < DNA_ORDER; k++) ae4_fire(&e); ae4_theta(&e, g_C[i]); }
        g_have = 1;
    }
    /* theta(fold) = theta(fire^8 start) + sum over the history of (byte + 1) * theta(fire^(8-i) of the i-th limb): 8 small-times-4096-bit sums instead of a fold and two 4096-bit multiplies */
    uint64_t th[AE4_L]; memcpy(th, g_T0, sizeof th);
    for (int i = 0; i < DNA_ORDER; i++) { uint64_t m = (uint64_t)d->hist[i] + 1, c = 0; for (int k = 0; k < AE4_L; k++) { unsigned __int128 t = (unsigned __int128)m * g_C[i][k] + th[k] + c; th[k] = (uint64_t)t; c = (uint64_t)(t >> 64); } }
    *idx = (ae4_digit(th, 0) | ae4_digit(th, 1) << 12) & IDXMASK;
    *chk = (uint16_t)(ae4_digit(th, 2) | (ae4_digit(th, 3) & 15) << 12);
    d->ca_idx = *idx; d->ca_chk = *chk; d->ca_ok = 1;
    if (d->pend >= 0) { d->nx[d->pend] = MEMO(*idx, *chk); d->pend = -1; }   /* the entry behind us now knows where its byte leads: the next walk past it costs a lookup, not a fold */
}

static int predict(dna_t *d, uint8_t *b) {
    uint32_t i; uint16_t c; address(d, &i, &c);
    const dna_e *e = &d->tab[i];
    if (e->state && e->chk == c) { *b = e->byte; return 1; }
    return 0;
}

static void learn(dna_t *d, uint8_t b) {                       /* MINE_INVARIANTS, then verify */
    uint32_t i; uint16_t c; address(d, &i, &c);
    dna_e *e = &d->tab[i];
    if (d->journaling && d->jn < DNA_JOURNAL) { d->jr[d->jn].idx = i; d->jr[d->jn].old = *e; d->jn++; }
    uint64_t was = eh(i, e);
    if (e->state && e->chk == c) {
        if (e->byte == b) { if (e->state == 1) d->verified++; e->state = 2; }
        else { e->byte = b; e->state = 1; d->refuted++; d->nx[i] = 0; }
    } else { e->byte = b; e->chk = c; e->state = 1; d->nx[i] = 0; }
    d->fp ^= was ^ eh(i, e);
    memmove(d->hist, d->hist + 1, DNA_ORDER - 1); d->hist[DNA_ORDER - 1] = b;
    uint64_t m = d->nomemo ? 0 : d->nx[i];
    if (m) { d->ca_idx = (uint32_t)(m & IDXMASK); d->ca_chk = (uint16_t)(m >> 22); d->ca_ok = 1; d->pend = -1; }   /* the address of the next history, read from the memo */
    else { d->ca_ok = 0; d->pend = d->nomemo ? -1 : (int64_t)i; }
}

void dna_commit(dna_t *d) { d->jn = 0; memcpy(d->hist0, d->hist, DNA_ORDER); }
void dna_rollback(dna_t *d) {
    while (d->jn) { d->jn--; uint32_t i = d->jr[d->jn].idx; d->fp ^= eh(i, &d->tab[i]) ^ eh(i, &d->jr[d->jn].old); d->tab[i] = d->jr[d->jn].old; d->nx[i] = 0; }
    memcpy(d->hist, d->hist0, DNA_ORDER); d->ca_ok = 0; d->pend = -1;
}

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

/* ---- keeping the genome between sessions ----
 * File: "ZDN1", DNA_BITS, DNA_ORDER, the used count, the fingerprint, then for each used entry (in table order) idx, byte, state, chk, memo, then an FNV-1a
 * checksum of everything before it. Bounded by the table: at most 2^DNA_BITS entries of 16 bytes. Written to a temporary file and renamed. */
static uint64_t fnv(uint64_t h, const void *p, size_t n) { const uint8_t *b = p; while (n--) { h ^= *b++; h *= 1099511628211ULL; } return h; }
static void put(FILE *f, uint64_t *h, const void *p, size_t n) { fwrite(p, 1, n, f); *h = fnv(*h, p, n); }

int dna_save(const dna_t *d, const char *path) {
    char tmp[1100]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "wb"); if (!f) return -1;
    uint64_t h = 1469598103934665603ULL; uint32_t n = 0;
    for (size_t i = 0; i < ((size_t)1 << DNA_BITS); i++) if (d->tab[i].state) n++;
    uint8_t hd[8] = { 'Z', 'D', 'N', '1', DNA_BITS, DNA_ORDER, 0, 0 };
    put(f, &h, hd, 8); put(f, &h, &n, 4); put(f, &h, &d->fp, 8);
    for (size_t i = 0; i < ((size_t)1 << DNA_BITS); i++) {
        const dna_e *e = &d->tab[i]; if (!e->state) continue;
        uint32_t ix = (uint32_t)i; uint8_t r[8] = { e->byte, e->state, (uint8_t)e->chk, (uint8_t)(e->chk >> 8), 0, 0, 0, 0 };
        put(f, &h, &ix, 4); put(f, &h, r, 4); put(f, &h, &d->nx[i], 8);
    }
    fwrite(&h, 1, 8, f);
    int bad = ferror(f); if (fclose(f)) bad = 1;
    if (bad) { remove(tmp); return -1; }
    remove(path); return rename(tmp, path);
}

int dna_load(dna_t *d, const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) return 1;
    uint64_t h = 1469598103934665603ULL, fp = 0, want = 0, have = 0; uint32_t n = 0; uint8_t hd[8]; int bad = 0;
    if (fread(hd, 1, 8, f) != 8 || memcmp(hd, "ZDN1", 4) || hd[4] != DNA_BITS || hd[5] != DNA_ORDER) bad = 1;
    if (!bad) { h = fnv(h, hd, 8); if (fread(&n, 1, 4, f) != 4 || fread(&fp, 1, 8, f) != 8) bad = 1; else { h = fnv(h, &n, 4); h = fnv(h, &fp, 8); } }
    if (!bad && n > ((uint32_t)1 << DNA_BITS)) bad = 1;
    dna_t t; memset(&t, 0, sizeof t); t.tab = calloc((size_t)1 << DNA_BITS, sizeof *t.tab); t.nx = calloc((size_t)1 << DNA_BITS, sizeof *t.nx);
    if (!t.tab || !t.nx) bad = 1;
    for (uint32_t k = 0; !bad && k < n; k++) {
        uint32_t ix; uint8_t r[4]; uint64_t m;
        if (fread(&ix, 1, 4, f) != 4 || fread(r, 1, 4, f) != 4 || fread(&m, 1, 8, f) != 8 || ix > IDXMASK || !r[1] || r[1] > 2) { bad = 1; break; }
        h = fnv(h, &ix, 4); h = fnv(h, r, 4); h = fnv(h, &m, 8);
        dna_e *e = &t.tab[ix]; e->byte = r[0]; e->state = r[1]; e->chk = (uint16_t)(r[2] | r[3] << 8); t.nx[ix] = m; t.fp ^= eh(ix, e);
    }
    if (!bad && (fread(&want, 1, 8, f) != 8 || want != h || t.fp != fp)) bad = 1;
    (void)have; fclose(f);
    if (bad) { free(t.tab); free(t.nx); memset(d->tab, 0, ((size_t)1 << DNA_BITS) * sizeof *d->tab); memset(d->nx, 0, ((size_t)1 << DNA_BITS) * sizeof *d->nx); d->fp = 0; dna_reset_history(d); return -1; }   /* refused: the genome is left empty */
    free(d->tab); free(d->nx); d->tab = t.tab; d->nx = t.nx; d->fp = t.fp; dna_reset_history(d); d->jn = 0;
    return 0;
}
