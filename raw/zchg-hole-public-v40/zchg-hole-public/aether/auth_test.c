/* auth_test.c - what can be shown about the pipe's tags (pipe_auth.h), and what cannot. Libc and libm only. */
#include "pipe_auth.h"
#include <stdlib.h>
static int fails;
#define CHECK(c, ...) do { int ok_ = (c); printf("  %s ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)
static uint64_t R = 88172645463325252ULL;
static uint64_t xs(void) { R ^= R << 13; R ^= R >> 7; R ^= R << 17; return R; }
static void rnd(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)xs(); }
int main(void) {
    uint8_t key[16], frame[1400], tag[TAGB]; rnd(key, 16); rnd(frame, sizeof frame); pa_tag(key, 16, 'f', frame, sizeof frame, tag);
    CHECK(pa_ok(key, 16, 'f', frame, sizeof frame, tag), "an untouched frame verifies");
    int acc = 0; for (size_t b = 0; b < sizeof frame * 8; b++) { frame[b / 8] ^= (uint8_t)(1 << (b % 8)); acc += pa_ok(key, 16, 'f', frame, sizeof frame, tag); frame[b / 8] ^= (uint8_t)(1 << (b % 8)); }
    CHECK(acc == 0, "all %zu single-bit alterations of a 1400-byte frame are rejected (%d accepted)", sizeof frame * 8, acc);
    acc = 0; for (int b = 0; b < TAGB * 8; b++) { tag[b / 8] ^= (uint8_t)(1 << (b % 8)); acc += pa_ok(key, 16, 'f', frame, sizeof frame, tag); tag[b / 8] ^= (uint8_t)(1 << (b % 8)); }
    CHECK(acc == 0, "all %d single-bit alterations of the tag are rejected", TAGB * 8);
    acc = 0; for (int b = 0; b < 128; b++) { key[b / 8] ^= (uint8_t)(1 << (b % 8)); acc += pa_ok(key, 16, 'f', frame, sizeof frame, tag); key[b / 8] ^= (uint8_t)(1 << (b % 8)); }
    CHECK(acc == 0, "a key that differs in any one of its 128 bits does not verify (%d accepted)", acc);
    const char labs[] = "fareRHbS"; int sep = 1; uint8_t t1[TAGB], t2[TAGB];
    for (int i = 0; i < 8; i++) for (int j = i + 1; j < 8; j++) { pa_tag(key, 16, labs[i], frame, 64, t1); pa_tag(key, 16, labs[j], frame, 64, t2); if (!memcmp(t1, t2, TAGB)) sep = 0; }
    CHECK(sep, "frame, ack, end, reply, reset and hello tags are different for the same bytes (no tag can be reused as another kind)");
    int rj = 0; uint8_t junk[TAGB]; for (int i = 0; i < 1000000; i++) { rnd(junk, TAGB); rj += pa_ok(key, 16, 'f', frame, sizeof frame, junk); }
    CHECK(rj == 0, "1,000,000 random 96-bit guesses at a tag: %d accepted (chance of one is about 1e6 / 2^96)", rj);
    /* sessions: different hello numbers, different keys; a tag from one session does not verify in another */
    uint8_t ns[8], nr[8], k1[KEYB], k2[KEYB], q[KEYB]; rnd(ns, 8); rnd(nr, 8); pa_session(key, 16, ns, nr, k1);
    int sd = 1, half = 0, tot = 0; for (int b = 0; b < 128; b++) { uint8_t *x = b < 64 ? ns : nr; int bb = b % 64; x[bb / 8] ^= (uint8_t)(1 << (bb % 8)); pa_session(key, 16, ns, nr, k2); x[bb / 8] ^= (uint8_t)(1 << (bb % 8));
        int d = 0; for (int i = 0; i < KEYB; i++) d += __builtin_popcount(k1[i] ^ k2[i]); if (!d) sd = 0; tot += d; half = d; }
    (void)half; (void)q;
    CHECK(sd, "flipping any one of the 128 hello bits changes the session key; on average %.1f of 128 key bits change (ideal 64)", tot / 128.0);
    pa_tag(k1, KEYB, 'f', frame, 200, t1); pa_session(key, 16, nr, ns, k2); CHECK(!pa_ok(k2, KEYB, 'f', frame, 200, t1), "a tag from one session does not verify in the next (replay across sessions)");
    /* diffusion of the tag itself: one flipped input bit should flip each tag bit about half the time */
    double cnt[TAGB * 8] = {0}; const int N = 4000; uint8_t m[48], m2[48], a[TAGB], b2[TAGB];
    for (int t = 0; t < N; t++) { rnd(m, 48); rnd(key, 16); memcpy(m2, m, 48); int bit = (int)(xs() % 384); m2[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        pa_tag(key, 16, 'f', m, 48, a); pa_tag(key, 16, 'f', m2, 48, b2); for (int i = 0; i < TAGB * 8; i++) if (((a[i / 8] ^ b2[i / 8]) >> (i % 8)) & 1) cnt[i]++; }
    double mn = 1, mx = 0; for (int i = 0; i < TAGB * 8; i++) { double f = cnt[i] / N; if (f < mn) mn = f; if (f > mx) mx = f; }
    CHECK(mn > 0.45 && mx < 0.55, "each of the 96 tag bits flips with probability %.3f to %.3f when one input bit flips (ideal 0.5, %d trials)", mn, mx, N);
    /* balance and collisions over many messages */
    enum { M = 200000 }; uint64_t *seen = malloc(M * 8); double ones[TAGB * 8] = {0}; int coll = 0;
    for (int t = 0; t < M; t++) { rnd(m, 48); pa_tag(key, 16, 'f', m, 48, a); memcpy(&seen[t], a, 8); for (int i = 0; i < TAGB * 8; i++) ones[i] += (a[i / 8] >> (i % 8)) & 1; }
    int cmp(const void *x, const void *y) { uint64_t p = *(const uint64_t *)x, qq = *(const uint64_t *)y; return p < qq ? -1 : p > qq; }
    qsort(seen, M, 8, cmp); for (int t = 1; t < M; t++) coll += seen[t] == seen[t - 1]; free(seen);
    mn = 1; mx = 0; for (int i = 0; i < TAGB * 8; i++) { double f = ones[i] / M; if (f < mn) mn = f; if (f > mx) mx = f; }
    CHECK(coll == 0, "no repeats of the first 64 tag bits among %d random messages (a 64-bit birthday collision would be expected about once in 4e9)", M);
    CHECK(mn > 0.49 && mx < 0.51, "each tag bit is 1 about half the time: %.4f to %.4f over %d messages", mn, mx, M);
    /* why TAG_OFF: the first block of ae4_mix does not diffuse. This is shown, not hidden. */
    double weak = 0; uint8_t o1[64], o2[64]; int chg0 = 0; for (int t = 0; t < 2000; t++) { rnd(m, 48); memcpy(m2, m, 48); int bit = (int)(xs() % 384); m2[bit / 8] ^= (uint8_t)(1 << (bit % 8)); ae4_mix(key, 16, "f", 1, m, 48, o1, 64); ae4_mix(key, 16, "f", 1, m2, 48, o2, 64); chg0 += o1[0] != o2[0]; }
    weak = chg0 / 2000.0;
    CHECK(weak < 0.1, "(documented weakness) output byte 0 of ae4_mix changes in only %.1f%% of trials when a random input bit flips, so tags and keys use bytes 32 and up", weak * node A);
    printf("\n  NOT shown: that ae4_mix resists a determined forger or key-recovery attack. These are statistical checks, not a proof, and it has had no outside analysis.\n");
    printf("%s\n", fails ? "FAILED" : "ALL PASS"); return fails ? 1 : 0;
}
