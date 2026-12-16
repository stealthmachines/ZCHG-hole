/* s8lib.c - see s8lib.h */
#include "s8lib.h"
#include <stdlib.h>
#include <string.h>

static uint64_t chunk_id(const uint8_t *c) { uint8_t o[8]; ae_mix("s8lib", 5, c, S8L_CHUNK, "", 0, o, 8); uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)o[i] << (8 * i); return v; }

int s8lib_init(s8lib_t *L) {
    memset(L, 0, sizeof *L);
    L->slot = calloc(S8L_SLOTS, sizeof *L->slot);
    L->hash = calloc(S8L_HASH, sizeof *L->hash);
    return L->slot && L->hash ? 0 : -1;
}
void s8lib_free(s8lib_t *L) { free(L->slot); free(L->hash); L->slot = NULL; L->hash = NULL; }

static int valid(const s8lib_t *L, const struct s8l_he *e) { return e->slot1 && L->slot[e->slot1 - 1].held && L->slot[e->slot1 - 1].id == e->id; }
static int find(const s8lib_t *L, uint64_t id) {                    /* slot or -1 */
    for (uint32_t h = (uint32_t)(id >> 20) & (S8L_HASH - 1), i = 0; i < S8L_HASH; i++, h = (h + 1) & (S8L_HASH - 1)) {
        const struct s8l_he *e = &L->hash[h];
        if (!e->slot1) return -1;
        if (e->id == id && valid(L, e)) return e->slot1 - 1;
    }
    return -1;
}
static void file(s8lib_t *L, unsigned slot, const uint8_t *c, uint64_t id, int confirmed) {
    s8l_slot_t *s = &L->slot[slot];
    memcpy(s->data, c, S8L_CHUNK); s->id = id; s->held = 1; s->confirmed = (uint8_t)confirmed;
    for (uint32_t h = (uint32_t)(id >> 20) & (S8L_HASH - 1), i = 0; i < S8L_HASH; i++, h = (h + 1) & (S8L_HASH - 1)) {
        struct s8l_he *e = &L->hash[h];
        if (!e->slot1 || !valid(L, e) || e->id == id) { e->id = id; e->slot1 = (int32_t)slot + 1; return; }
    }
}

size_t s8lib_send(s8lib_t *L, ae_link_t *l, const uint8_t *in, size_t n, size_t *used, uint8_t *frame) {
    uint8_t pay[S8_PAY_MAX]; memset(pay, 0, sizeof pay);
    size_t at = 6, taken = 0; int count = 0; uint32_t bitmap = 0; int lastlen = S8L_CHUNK;
    s8l_pend_t *p = &L->pend[l->frames % S8L_PEND]; p->seq = l->frames; p->n = 0;
    while (taken < n && count < 32) {
        size_t rem = n - taken, cl = rem < S8L_CHUNK ? rem : S8L_CHUNK;
        uint8_t c[S8L_CHUNK]; memset(c, 0, sizeof c); memcpy(c, in + taken, cl);
        int slot = -1;
        if (cl == S8L_CHUNK) { slot = find(L, chunk_id(c)); if (slot >= 0 && !L->slot[slot].confirmed) slot = -2; }
        if (slot >= 0) {                                                  /* the far end holds it: 2 bytes */
            if (at + 2 > S8_PAY_MAX) break;
            pay[at++] = (uint8_t)slot; pay[at++] = (uint8_t)(slot >> 8); bitmap |= 1u << count; L->refs++;
        } else {                                                          /* in full, with the slot to file it under */
            if (at + 2 + S8L_CHUNK > S8_PAY_MAX || (cl == S8L_CHUNK && p->n >= S8L_PMAX)) break;
            unsigned fs = S8L_NONE;
            if (cl == S8L_CHUNK) {
                uint64_t id = chunk_id(c);
                fs = L->next; L->next = (L->next + 1) % S8L_SLOTS;
                if (L->slot[fs].held && L->slot[fs].confirmed) L->slot[fs].confirmed = 0;
                file(L, fs, c, id, 0); p->slot[p->n++] = (uint16_t)fs;
            } else { lastlen = (int)cl; L->short_chunks++; }
            pay[at++] = (uint8_t)fs; pay[at++] = (uint8_t)(fs >> 8); memcpy(pay + at, c, S8L_CHUNK); at += S8L_CHUNK; L->literals++;
        }
        taken += cl; count++;
        if (cl < S8L_CHUNK) break;
    }
    pay[0] = (uint8_t)count; memcpy(pay + 1, &bitmap, 4); pay[5] = (uint8_t)lastlen;
    *used = taken;
    return s8_send(l, pay, at, frame);
}

void s8lib_ack(s8lib_t *L, uint64_t seq) {
    s8l_pend_t *p = &L->pend[seq % S8L_PEND];
    if (p->seq != seq) return;
    for (int i = 0; i < p->n; i++) { s8l_slot_t *s = &L->slot[p->slot[i]]; if (s->held) s->confirmed = 1; }
    p->seq = ~0ULL; p->n = 0;
}
void s8lib_forget(s8lib_t *L) { for (uint32_t i = 0; i < S8L_SLOTS; i++) L->slot[i].confirmed = 0; }

int s8lib_recv(s8lib_t *L, ae_link_t *l, const uint8_t *frame, size_t flen, uint8_t *out) {
    uint8_t pay[S8_PAY_MAX + 8];
    int rc = s8_recv(l, frame, flen, pay);
    if (rc < 6) return rc < 0 ? rc : -1;
    size_t n = (size_t)rc;
    int count = pay[0]; uint32_t bitmap; memcpy(&bitmap, pay + 1, 4); int lastlen = pay[5];
    size_t at = 6, o = 0;
    /* a reference to a slot not held: refuse the frame (the far end sends it in full); literals before it are still filed */
    for (int i = 0; i < count; i++) {
        if (at + 2 > n) return -1;
        unsigned slot = pay[at] | (unsigned)pay[at + 1] << 8; at += 2;
        if ((bitmap >> i) & 1) {
            if (slot >= S8L_SLOTS || !L->slot[slot].held) return -3;
            memcpy(out + o, L->slot[slot].data, S8L_CHUNK); o += S8L_CHUNK; L->refs++;
        } else {
            if (at + S8L_CHUNK > n) return -1;
            if (slot != S8L_NONE && slot < S8L_SLOTS) file(L, slot, pay + at, chunk_id(pay + at), 1);
            memcpy(out + o, pay + at, S8L_CHUNK); at += S8L_CHUNK; o += S8L_CHUNK; L->literals++;
        }
    }
    if (count && lastlen < S8L_CHUNK) o -= (size_t)(S8L_CHUNK - lastlen);
    return (int)o;
}
