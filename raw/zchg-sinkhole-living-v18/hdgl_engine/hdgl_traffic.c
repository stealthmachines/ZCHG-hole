/* hdgl_traffic.c - see hdgl_traffic.h */
#include "hdgl_traffic.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t hash_bytes(const uint8_t *p, size_t n, uint64_t seed) {
    uint64_t h = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t o = 0; o < n; o += 8) {
        uint64_t w = 0;
        memcpy(&w, p + o, n - o < 8 ? n - o : 8);
        h = (h ^ w) * 0xff51afd7ed558ccdULL;
        h ^= h >> 32;
    }
    return (uint32_t)(h ^ (h >> 29));
}

int hdgl_traffic_init(hdgl_traffic_t *t) {
    memset(t, 0, sizeof *t);
    t->cap = HDGL_TRAFFIC_CAP;
    t->hmask = 2 * HDGL_TRAFFIC_CAP - 1;
    t->tick = malloc((size_t)t->cap * HDGL_TICK_BYTES);
    t->word = malloc((size_t)t->cap * HDGL_WORD);
    t->exact = calloc(t->hmask + 1, 4);
    for (int q = 0; q < 4; q++) t->part[q] = calloc(t->hmask + 1, 4);
    if (!t->tick || !t->word || !t->exact || !t->part[0] || !t->part[1] || !t->part[2] || !t->part[3]) {
        hdgl_traffic_free(t);
        return -1;
    }
    return 0;
}

void hdgl_traffic_free(hdgl_traffic_t *t) {
    free(t->tick); free(t->word); free(t->exact);
    for (int q = 0; q < 4; q++) free(t->part[q]);
    memset(t, 0, sizeof *t);
}

/* an admission number names a live slot while fewer than cap came after it */
static bool alive(const hdgl_traffic_t *t, uint32_t adm) { return adm < t->count && t->count - adm <= t->cap; }

/* the readout's quarters: rungs {0-3} {4-7} {8-11} {12-13} as byte pairs */
static uint32_t quarter(const uint8_t w[HDGL_WORD], int q) {
    return hash_bytes(w + 2 * q, q == 3 ? 1 : 2, (uint64_t)q + 1);
}

void hdgl_traffic_admit(hdgl_traffic_t *t, const uint8_t tick[HDGL_TICK_BYTES]) {
    uint32_t adm = t->count++, slot = adm % t->cap;
    memcpy(t->tick[slot], tick, HDGL_TICK_BYTES);
    hdgl_carrier_read(tick, t->word[slot]);
    const uint8_t *w = t->word[slot];
    t->exact[hash_bytes(w, HDGL_WORD, 0) & t->hmask] = adm + 1;              /* newest wins */
    for (int q = 0; q < 4; q++) t->part[q][quarter(w, q) & t->hmask] = adm + 1;
}

long hdgl_traffic_find(const hdgl_traffic_t *t, const uint8_t word[HDGL_WORD]) {
    if (!t->tick) return -1;
    uint32_t e = t->exact[hash_bytes(word, HDGL_WORD, 0) & t->hmask];
    if (!e || !alive(t, e - 1)) return -1;
    uint32_t slot = (e - 1) % t->cap;
    return memcmp(t->word[slot], word, HDGL_WORD) == 0 ? (long)slot : -1;
}

long hdgl_traffic_near(const hdgl_traffic_t *t, const uint8_t word[HDGL_WORD], uint16_t *mask) {
    if (!t->tick || t->count == 0) return -1;
    long best = -1;
    int best_n = HDGL_NEAR_RUNGS + 1;
    uint32_t cand[5];
    cand[0] = t->count;                                      /* the tick admitted last */
    for (int q = 0; q < 4; q++) cand[q + 1] = t->part[q][quarter(word, q) & t->hmask];
    for (int c = 0; c < 5; c++) {
        if (!cand[c] || !alive(t, cand[c] - 1)) continue;
        uint32_t slot = (cand[c] - 1) % t->cap;
        const uint8_t *b = t->word[slot];
        uint16_t m = 0;
        int n = 0;
        for (int s = 0; s < 14; s++)
            if (hdgl_nibble(b, s) != hdgl_nibble(word, s)) { m |= (uint16_t)(1u << s); n++; }
        if (n < best_n) { best_n = n; best = (long)slot; *mask = m; }
    }
    return best;
}

void hdgl_traffic_moved(const hdgl_traffic_t *t, uint32_t slot, uint16_t mask, const uint8_t word[HDGL_WORD],
                        uint8_t out[HDGL_TICK_BYTES]) {
    float v[14];
    memcpy(v, t->tick[slot % t->cap], sizeof v);
    for (int s = 0; s < 14; s++) if (mask >> s & 1) v[s] = hdgl_carrier_value(s, hdgl_nibble(word, s));
    memcpy(out, v, sizeof v);
}

int hdgl_traffic_save(const hdgl_traffic_t *t, const char *path) {
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    uint32_t n = t->count < t->cap ? t->count : t->cap;
    int ok = fwrite("HDGLTRF1", 1, 8, f) == 8 && fwrite(&n, 4, 1, f) == 1;
    for (uint32_t i = 0; ok && i < n; i++) {                  /* oldest first */
        uint32_t adm = t->count - n + i;
        ok = fwrite(t->tick[adm % t->cap], HDGL_TICK_BYTES, 1, f) == 1;
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok || rename(tmp, path) != 0) { remove(tmp); return -1; }
    return 0;
}

int hdgl_traffic_load(hdgl_traffic_t *t, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;                                         /* nothing learned yet */
    char magic[8];
    uint32_t n;
    uint8_t tick[HDGL_TICK_BYTES];
    int rc = -1;
    if (fread(magic, 1, 8, f) == 8 && !memcmp(magic, "HDGLTRF1", 8) && fread(&n, 4, 1, f) == 1 && n <= t->cap) {
        rc = 0;
        for (uint32_t i = 0; i < n; i++) {
            if (fread(tick, HDGL_TICK_BYTES, 1, f) != 1) { rc = -1; break; }
            hdgl_traffic_admit(t, tick);
        }
    }
    fclose(f);
    return rc;
}

uint64_t hdgl_traffic_fold(const hdgl_traffic_t *t) {
    const uint64_t P = (1ULL << 61) - 1, G = 0x9E3779B97F4A7C15ULL % P;
    uint64_t acc = t->count, c = G;
    uint32_t n = t->count < t->cap ? t->count : t->cap;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *p = t->tick[(t->count - n + i) % t->cap];
        for (int o = 0; o < HDGL_TICK_BYTES; o += 4) {
            uint32_t w;
            memcpy(&w, p + o, 4);
            acc = (uint64_t)(((__uint128_t)w * c + acc) % P);
            c += G; if (c >= P) c -= P;
        }
    }
    return acc;
}
