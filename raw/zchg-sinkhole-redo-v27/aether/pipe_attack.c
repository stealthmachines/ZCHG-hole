/* pipe_attack.c - an attacker who is NOT holding the key, sending things at a running sink from the allowed address (so the address filter does not help).
 * usage: pipe_attack <sink-ip> <port> <real-key>   (the real key is used only to play the honest peer for the replay and bit-flip steps)
 * Libc and libm only. */
#define _GNU_SOURCE
#include "pipe_auth.h"
#include <arpa/inet.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
static int fails, s; static struct sockaddr_in to; static uint64_t R = 1234567ULL;
#define CHECK(c, ...) do { int ok_ = (c); printf("  %s ", ok_ ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void rnd(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) { R ^= R << 13; R ^= R >> 7; R ^= R << 17; p[i] = (uint8_t)R; } }
static void tx(const uint8_t *b, size_t n) { sendto(s, b, n, 0, (struct sockaddr *)&to, sizeof to); }
static int rx(uint8_t *b, size_t cap, int ms) { struct pollfd p = { s, POLLIN, 0 }; if (poll(&p, 1, ms) <= 0) return 0; return (int)recv(s, b, cap, 0); }
static int silent(int ms) { uint8_t b[128]; return rx(b, sizeof b, ms) == 0; }
static int hello(const uint8_t *key, size_t kl, uint8_t ks[KEYB]) {                         /* the honest hello: returns 1 and the session key */
    uint8_t m[11 + TAGB], r[64], ns[8], nn[16]; rnd(ns, 8); m[0] = m[1] = 0; m[2] = 'H'; memcpy(m + 3, ns, 8); pa_tag(key, kl, 'H', m, 11, m + 11); tx(m, sizeof m);
    int n = rx(r, sizeof r, 500); if (n != 9 + TAGB || r[0] != 'B') return 0; memcpy(nn, ns, 8); memcpy(nn + 8, r + 1, 8); if (!pa_ok(key, kl, 'b', nn, 16, r + 9)) return 0;
    pa_session(key, kl, ns, r + 1, ks); return 1; }
static int reset(const uint8_t ks[KEYB], uint8_t epoch, uint8_t *pkt) {                      /* 'R' tagged under the session key; returns 1 if the sink answered with a valid ack */
    uint8_t r[64]; memset(pkt, 0, 12); pkt[2] = 'R'; pkt[3] = epoch; pa_tag(ks, KEYB, 'R', pkt, 12, pkt + 12); tx(pkt, 12 + TAGB);
    int n = rx(r, sizeof r, 500); return n == 10 + TAGB && r[0] == 'A' && pa_ok(ks, KEYB, 'a', r, 10, r + 10); }
static int frame(const uint8_t ks[KEYB], uint8_t epoch, uint32_t seq, int flip, uint8_t *pkt, size_t *pl) {   /* a raw (0xFFFF) frame; flip >= 0 alters that bit AFTER tagging */
    uint8_t r[64]; size_t fl = 2 + 16; pkt[0] = pkt[1] = 0xFF; memcpy(pkt + 2, "sixteen bytes!!!", 16); put32(pkt + fl, ((uint32_t)epoch << 24) | seq); put32(pkt + fl + 4, 0);
    pa_tag(ks, KEYB, 'f', pkt, fl + 8, pkt + fl + 8); *pl = fl + 8 + TAGB; if (flip >= 0) pkt[flip / 8] ^= (uint8_t)(1 << (flip % 8)); tx(pkt, *pl);
    int n = rx(r, sizeof r, 400); return n == 10 + TAGB && r[0] == 'A' && pa_ok(ks, KEYB, 'a', r, 10, r + 10); }
int main(int argc, char **argv) {
    if (argc < 4) return 2;
    s = socket(AF_INET, SOCK_DGRAM, 0); to.sin_family = AF_INET; to.sin_port = htons(atoi(argv[2])); inet_pton(AF_INET, argv[1], &to.sin_addr);
    const uint8_t *key = (const uint8_t *)argv[3]; size_t kl = strlen(argv[3]); uint8_t pkt[1500], ks1[KEYB], ks2[KEYB], junk[1400], wrong[] = "a-different-key"; size_t pl;
    printf("attacker with no key, same source address as the allowed peer:\n");
    int quiet = 1; for (int i = 0; i < 200; i++) { rnd(junk, 1 + (size_t)(i * 7) % 1399); tx(junk, 1 + (size_t)(i * 7) % 1399); quiet &= silent(1); }
    CHECK(quiet && silent(300), "200 random datagrams of random length: no reply");
    uint8_t bare[12] = { 0, 0, 'R', 1 }; tx(bare, 12); CHECK(silent(300), "an untagged reset ('R', the old format): no reply");
    uint8_t bareE[3] = { 0, 0, 'E' }; tx(bareE, 3); CHECK(silent(300), "an untagged end-of-stream request ('E'): no reply");
    uint8_t h[11 + TAGB]; memset(h, 0, sizeof h); h[2] = 'H'; rnd(h + 3, 8); pa_tag(wrong, sizeof wrong - 1, 'H', h, 11, h + 11); tx(h, sizeof h); CHECK(silent(300), "a hello tagged under a wrong key: no reply (the sink does not even show it holds the secret)");
    printf("an honest session, then an attacker working from what it recorded:\n");
    uint8_t rpkt1[40]; CHECK(hello(key, kl, ks1), "honest hello: both ends show they hold the secret");
    CHECK(reset(ks1, 1, rpkt1), "honest reset under the session key is acknowledged");
    CHECK(frame(ks1, 1, 0, -1, pkt, &pl), "an honest frame is acknowledged");
    uint8_t recorded[200]; memcpy(recorded, pkt, pl); size_t rl = pl;
    int allrej = 1; for (int b = 0; b < (int)(pl * 8); b += 7) { size_t l2; if (frame(ks1, 1, 1, b, pkt, &l2)) allrej = 0; }
    CHECK(allrej, "the same frame with any one of %zu sampled bits altered in transit: never acknowledged", pl * 8 / 7);
    CHECK(hello(key, kl, ks2), "a second honest hello (a new session begins)");
    tx(rpkt1, 12 + TAGB); { uint8_t r[64]; CHECK(rx(r, sizeof r, 400) == 0, "the first session's recorded reset, replayed: dropped, no new session"); }
    CHECK(reset(ks2, 2, rpkt1), "the new session's own reset is acknowledged");
    tx(recorded, rl); { uint8_t r[64]; CHECK(rx(r, sizeof r, 400) == 0, "the first session's recorded frame, replayed into the new session: not acknowledged"); }
    uint8_t wks[KEYB]; memset(wks, 7, KEYB); CHECK(!frame(wks, 2, 0, -1, pkt, &pl), "a frame tagged under a made-up key: not acknowledged");
    CHECK(frame(ks2, 2, 0, -1, pkt, &pl), "an honest frame in the new session is still acknowledged (the attacks changed nothing)");
    printf("%s\n", fails ? "FAILED" : "ALL PASS"); return fails ? 1 : 0;
}
