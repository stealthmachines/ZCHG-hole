/* pipe_lib_test.c - the pipe library: two ends in one process over loopback, whole messages both ways, on a clean link and on a bad one (loss, reordering, duplicates),
 * with the session renewed many times, a wrong-key end, and junk datagrams thrown at both. Every message must arrive whole, once, in order. */
#define _GNU_SOURCE
#include "pipe_lib.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) printf("  ok    "); else { printf("  FAIL  "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }

/* message i of stream `dir`: a deterministic mixture of DNS-looking, log-looking and random messages, lengths 12 to 1400 */
static size_t gen(int dir, uint32_t i, uint8_t *m) {
    uint64_t r = (uint64_t)(i + 1) * 0x9E3779B97F4A7C15ULL ^ (uint64_t)(dir + 1) * 0xD1342543DE82EF95ULL; xs(&r); xs(&r);
    int k = (int)(xs(&r) % 4); size_t n;
    if (k == 0) { n = 28 + xs(&r) % 40; m[0] = (uint8_t)(i >> 8); m[1] = (uint8_t)i; m[2] = 1; m[3] = 0; memcpy(m + 4, "\0\1\0\0\0\0\0\0", 8); for (size_t j = 12; j < n; j++) m[j] = "\3www\7example\3com\0\0\1\0\1"[j % 20]; }
    else if (k == 1) n = (size_t)snprintf((char *)m, 200, "{\"client\": \"10.0.0.%u\", \"qname\": \"host%u.example.com\", \"qtype\": \"A\", \"ms\": %u, \"seq\": %u}\n", (unsigned)(xs(&r) % 250), (unsigned)(xs(&r) % 900), (unsigned)(xs(&r) % 60), i);
    else if (k == 2) { n = 12 + xs(&r) % 1388; for (size_t j = 0; j < n; j++) m[j] = (uint8_t)xs(&r); }
    else { n = 200 + xs(&r) % 600; for (size_t j = 0; j < n; j++) m[j] = (uint8_t)("0.0.0.0 ads123.track.com\n"[j % 25] ^ (j < 8 ? (uint8_t)i : 0)); }
    m[n - 1] ^= (uint8_t)i; return n;
}
typedef struct { int dir; uint32_t got; int bad; uint64_t bytes; } sink_t;
static void on_msg(void *u, uint32_t ip, const uint8_t *m, size_t n) {
    (void)ip; sink_t *s = u; uint8_t e[1500]; size_t en = gen(s->dir, s->got, e);
    if (n != en || memcmp(e, m, n)) s->bad++;
    s->got++; s->bytes += n;
}
static void pump(pipe_ctx *a, pipe_ctx *b, int ms) { pipe_run(a, ms); pipe_run(b, ms); }
static int both_up(pipe_ctx *a, pipe_ctx *b) { uint32_t lo = inet_addr("127.0.0.1"); return pipe_up(a, lo) && pipe_up(b, lo); }

static int g_codec_a, g_codec_b;
static int run(const char *title, int loss, int swap, int dup, uint32_t frames_limit, int window, int n, int port, int delay) {
    printf("%s\n", title);
    const uint8_t key[] = "lib-test-key"; uint32_t lo = inet_addr("127.0.0.1");
    sink_t sa = { 1, 0, 0, 0 }, sb = { 0, 0, 0, 0 };                      /* a receives what b sent (dir 1), b receives what a sent (dir 0) */
    pipe_ctx *a = pipe_new("127.0.0.1", port, key, sizeof key - 1, NULL, on_msg, &sa), *b = pipe_new("127.0.0.1", port + 1, key, sizeof key - 1, NULL, on_msg, &sb);
    CHECK(a && b, "two ends bound");
    if (!a || !b) return 1;
    pipe_set_codec(a, g_codec_a); pipe_set_codec(b, g_codec_b); pipe_add_peer(a, lo, port + 1); pipe_add_peer(b, lo, port);
    pipe_set_impair(a, loss, swap, dup); pipe_set_impair(b, loss, swap, dup); pipe_set_limits(a, frames_limit, window); pipe_set_limits(b, frames_limit, window); pipe_set_delay(a, delay, delay / 4); pipe_set_delay(b, delay, delay / 4);
    double t0 = now(); while (!both_up(a, b) && now() - t0 < 10) pump(a, b, 5);
    CHECK(both_up(a, b), "both sessions up (%.2f s)", now() - t0);
    uint32_t ia = 0, ib = 0; uint8_t m[1500]; t0 = now(); uint64_t sent = 0;
    while ((sa.got < (uint32_t)n || sb.got < (uint32_t)n) && now() - t0 < 120) {
        for (int k = 0; k < 8 && ia < (uint32_t)n; k++) { size_t l = gen(0, ia, m); if (pipe_send(a, lo, m, l) == 0) { ia++; sent += l; } else break; }
        for (int k = 0; k < 8 && ib < (uint32_t)n; k++) { size_t l = gen(1, ib, m); if (pipe_send(b, lo, m, l) == 0) { ib++; sent += l; } else break; }
        pump(a, b, 1);
    }
    double el = now() - t0; pipe_stats x, y; pipe_stats_get(a, &x); pipe_stats_get(b, &y);
    CHECK(sa.got == (uint32_t)n && sb.got == (uint32_t)n, "all %d messages each way arrived (a got %u, b got %u) in %.2f s", n, sa.got, sb.got, el);
    CHECK(sa.bad == 0 && sb.bad == 0, "every message whole, once, in order (%d + %d wrong)", sa.bad, sb.bad);
    printf("        %llu message bytes both ways; wire out %llu + %llu B (%.3fx); frames %llu + %llu; resends %llu + %llu; sessions out %llu + %llu; %.0f KiB/s\n",
           (unsigned long long)sent, (unsigned long long)x.wire_out, (unsigned long long)y.wire_out, (double)(x.wire_out + y.wire_out) / (double)sent,
           (unsigned long long)x.frames_out, (unsigned long long)y.frames_out, (unsigned long long)x.resends, (unsigned long long)y.resends,
           (unsigned long long)x.sessions_out, (unsigned long long)y.sessions_out, sent / 1024.0 / el);
    if (frames_limit < 1000) CHECK(x.sessions_out > 3, "the session was renewed %llu times and no message was lost", (unsigned long long)x.sessions_out);
    pipe_free(a); pipe_free(b); return 0;
}

int main(int argc, char **argv) {
    printf("pipe library test\n");
    if (argc > 2) { g_codec_a = g_codec_b = atoi(argv[1]); run("one codec", atoi(argv[2]), atoi(argv[2]), atoi(argv[2]), 1u << 22, 32, argc > 3 ? atoi(argv[3]) : 300, 21300, 0); return fails; }
    run("1. clean link", 0, 0, 0, 1u << 22, 32, 4000, 21000, 0);
    run("2. bad link: 5% loss, 5% reordered, 5% duplicated", 5, 5, 5, 1u << 22, 32, 3000, 21010, 0);
    run("3. bad link and the session renewed every 40 frames", 5, 5, 5, 40, 16, 3000, 21020, 0);
    run("3b. a long link: 40 ms each way (+-10 ms), 5% loss, 5% reordered, 5% duplicated, window 64", 5, 5, 5, 1u << 22, 64, 1500, 21050, 40);
    { static const char *N[] = { "hybrid", "plain", "spiral8", "wave" };
      for (int k = 1; k < 4; k++) { char t[160]; g_codec_a = g_codec_b = k; snprintf(t, sizeof t, "5.%d the %s codec, both ends: clean link, then 5%% loss, 5%% reordered, 5%% duplicated", k, N[k]); run(t, 0, 0, 0, 1u << 22, 32, 1500, 21100 + k * 20, 0); run(t, 5, 5, 5, 1u << 22, 32, 1500, 21110 + k * 20, 0); }
      g_codec_a = 1; g_codec_b = 3; run("5.4 mixed ends: one sends plain, the other wave, 5% loss", 5, 5, 5, 1u << 22, 32, 1000, 21200, 0);
      g_codec_a = 2; g_codec_b = 0; run("5.5 mixed ends: one sends spiral8, the other hybrid, 5% loss", 5, 5, 5, 1u << 22, 32, 1000, 21220, 0);
      g_codec_a = g_codec_b = 0; CHECK(pipe_codec_by_name("wave") == 3 && pipe_codec_by_name("") == 0 && pipe_codec_by_name("tor") == -1, "codec names"); }
    printf("4. a wrong key, and junk\n");
    {
        uint32_t lo = inet_addr("127.0.0.1"); sink_t s1 = { 1, 0, 0, 0 }, s2 = { 0, 0, 0, 0 };
        pipe_ctx *a = pipe_new("127.0.0.1", 21030, (const uint8_t *)"one-key", 7, NULL, on_msg, &s1), *b = pipe_new("127.0.0.1", 21031, (const uint8_t *)"another", 7, NULL, on_msg, &s2);
        pipe_add_peer(a, lo, 21031); pipe_add_peer(b, lo, 21030); double t0 = now(); while (now() - t0 < 4) pump(a, b, 5);
        CHECK(!pipe_up(a, lo) && !pipe_up(b, lo), "ends with different keys never get a session");
        uint8_t m[8] = "x"; CHECK(pipe_send(a, lo, m, 1) == -1, "and a send says no session");
        pipe_free(a); pipe_free(b);
    }
    {
        const uint8_t key[] = "lib-test-key"; uint32_t lo = inet_addr("127.0.0.1"); sink_t sa = { 1, 0, 0, 0 }, sb = { 0, 0, 0, 0 };
        pipe_ctx *a = pipe_new("127.0.0.1", 21040, key, sizeof key - 1, NULL, on_msg, &sa), *b = pipe_new("127.0.0.1", 21041, key, sizeof key - 1, NULL, on_msg, &sb);
        pipe_add_peer(a, lo, 21041); pipe_add_peer(b, lo, 21040); double t0 = now(); while (!both_up(a, b) && now() - t0 < 10) pump(a, b, 5);
        int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in to; memset(&to, 0, sizeof to); to.sin_family = AF_INET; to.sin_addr.s_addr = lo; uint64_t r = 12345;
        uint8_t j[1400]; uint32_t ia = 0; uint8_t m[1500];
        for (int i = 0; i < 4000; i++) {                                        /* junk at both ends, every shape, every direction byte, from the peer's own address */
            size_t n = 1 + xs(&r) % 1399; for (size_t k = 0; k < n; k++) j[k] = (uint8_t)xs(&r); if (i % 3 == 0) j[0] = 1 + (uint8_t)(xs(&r) & 1); if (i % 5 == 0 && n > 4) { j[1] = j[2] = 0; j[3] = "HRBAE"[xs(&r) % 5]; }
            to.sin_port = htons(i & 1 ? 21040 : 21041); sendto(s, j, n, 0, (struct sockaddr *)&to, sizeof to);
            if (i % 50 == 0) { size_t l = gen(0, ia, m); if (pipe_send(a, lo, m, l) == 0) ia++; pump(a, b, 0); }
        }
        t0 = now(); while (sb.got < ia && now() - t0 < 10) pump(a, b, 2);
        pipe_stats x; pipe_stats_get(b, &x);
        CHECK(sb.got == ia && sb.bad == 0, "4000 junk datagrams of every shape: the session carried on, %u of %u messages arrived intact", sb.got, ia);
        CHECK(both_up(a, b), "and both sessions are still up");
        close(s); pipe_free(a); pipe_free(b);
    }
    printf("%s\n", fails ? "SOME FAILED" : "ALL PASS"); return fails ? 1 : 0;
}
