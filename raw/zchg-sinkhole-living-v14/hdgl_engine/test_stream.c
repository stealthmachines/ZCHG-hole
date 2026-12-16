/* test_stream.c - selftest and UDP loopback benchmark for the stream.
 *   ./test_stream [--library <cache>] [--bench] [--ticks N] [--withhold-every N] */
#define _POSIX_C_SOURCE 200809L
#include "hdgl_stream.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t rng = 7;
static uint64_t xs(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static double unit(void) { return (double)(xs() >> 11) / 9007199254740992.0; }
static double lat_frac = 0;      /* of the novel ticks: points of the emergent lattice */

/* `count` ticks: `hit` of them library structures (90% from a hot set of
 * 150, the rest anywhere in the library); of the others, `dual` are the
 * cascade of the last two library ladders sent, the rest novel noise. */
static uint8_t *make_stream_dual(const hdgl_library_t *L, size_t count, double hit, double dual, uint64_t seed) {
    uint8_t *s = malloc(count * HDGL_TICK_BYTES);
    uint32_t hot[150], last[2] = {0, 1};
    rng = seed;
    for (int i = 0; i < 150; i++) hot[i] = (uint32_t)(xs() % L->count);
    for (size_t i = 0; i < count; i++) {
        uint8_t *t = s + i * HDGL_TICK_BYTES;
        if (unit() < hit) {
            uint32_t j = unit() < 0.9 ? hot[xs() % 150] : (uint32_t)(xs() % L->count);
            memcpy(t, L->tick[j], HDGL_TICK_BYTES);
            last[1] = last[0]; last[0] = j;
        } else if (i >= 2 && unit() < dual) {
            hdgl_cascade(L->tick[last[0]], L->tick[last[1]], t);
        } else if (unit() < lat_frac) {
            memcpy(t, L->lat_tick[xs() % L->lat_count], HDGL_TICK_BYTES);
        } else {
            float v[14];
            for (int k = 0; k < 7; k++) { v[k] = (float)(2.0 * unit()); v[7 + k] = (float)(6.283185307179586 * unit()); }
            memcpy(t, v, sizeof v);
        }
    }
    return s;
}

static uint8_t *make_stream(const hdgl_library_t *L, size_t count, double hit, uint64_t seed) {
    return make_stream_dual(L, count, hit, 0.0, seed);
}

typedef struct { uint8_t *buf; size_t n, cap; } sink_t;
static void sink_emit(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]) {
    sink_t *s = ctx;
    if (s->n < s->cap) memcpy(s->buf + s->n * HDGL_TICK_BYTES, tick, HDGL_TICK_BYTES);
    s->n++;
}
typedef struct { uint64_t h; uint64_t n; } hash_t;
static uint64_t fnv(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}
static void hash_emit(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]) {
    hash_t *h = ctx; h->h = fnv(h->h, tick, HDGL_TICK_BYTES); h->n++;
}

static void selftest(const hdgl_library_t *L) {
    double phi = hdgl_phi_emergent();
    assert((int)(phi * node A) == 161 && phi * phi == phi + 1.0);
    printf("PASS: phi emerges from x^2 = x + 1 (floor(phi*node A) = 161); lattice %u ladders, genome64 %016llx\n",
           L->lat_count, (unsigned long long)L->genome64);
    hdgl_encoder_t enc;
    assert(hdgl_encoder_init(&enc, L) == 0);
    assert(enc.clock.period == 60 && enc.clock.span == 10920);
    /* the wire sizes, one tick at a time */
    hdgl_item_t it = {0};
    uint8_t dg[HDGL_DATAGRAM_MAX];
    hdgl_clock_point(&enc.clock, 0, &it.a, &it.b);
    it.mode = HDGL_MODE_LIBHIT; assert(hdgl_pack_items(&enc.clock, &it, 1, dg, sizeof dg) == 16);
    it.mode = HDGL_MODE_FULL7;  assert(hdgl_pack_items(&enc.clock, &it, 1, dg, sizeof dg) == 72);
    it.mode = HDGL_MODE_SPARSE; assert(hdgl_pack_items(&enc.clock, &it, 1, dg, sizeof dg) == 20);

    /* 160 ticks through real UDP sockets; datagrams 3..8 (96 ticks, more than
     * one trace period) never arrive the first time, then come back reversed */
    enum { N = 160 };
    uint8_t *stream = make_stream(L, N, 0.6, 7);
    hdgl_item_t items[N];
    for (int i = 0; i < N; i++) hdgl_encode(&enc, stream + i * HDGL_TICK_BYTES, &items[i]);
    int tx = socket(AF_INET, SOCK_DGRAM, 0), rx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    assert(bind(rx, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(rx, (struct sockaddr *)&a, &al) == 0);
    sink_t sink = { malloc(N * HDGL_TICK_BYTES), 0, N };
    hdgl_decoder_t dec;
    assert(hdgl_decoder_init(&dec, L, sink_emit, &sink) == 0);
    uint8_t buf[2048];
    for (int i = 0; i < N; i += HDGL_BATCH) {
        if (i >= 32 && i < 128) continue;
        size_t len = hdgl_pack_items(&enc.clock, items + i, HDGL_BATCH, dg, sizeof dg);
        sendto(tx, dg, len, 0, (struct sockaddr *)&a, sizeof a);
        ssize_t r = recv(rx, buf, sizeof buf, 0);
        assert(r > 0 && hdgl_decode(&dec, buf, (size_t)r));
    }
    int64_t lost[128];
    size_t nl = hdgl_decoder_missing(&dec, lost, 128);
    assert(dec.next_k == 32 && dec.high_k == 159 && nl == 96);
    for (size_t i = 0; i < nl; i++) assert(lost[i] == 32 + (int64_t)i);          /* exactly those */
    for (int i = 112; i >= 32; i -= HDGL_BATCH) {
        size_t len = hdgl_pack_items(&enc.clock, items + i, HDGL_BATCH, dg, sizeof dg);
        sendto(tx, dg, len, 0, (struct sockaddr *)&a, sizeof a);
        ssize_t r = recv(rx, buf, sizeof buf, 0);
        assert(r > 0 && hdgl_decode(&dec, buf, (size_t)r));
    }
    assert(dec.next_k == N && sink.n == N && memcmp(sink.buf, stream, N * HDGL_TICK_BYTES) == 0);
    printf("PASS: %d ticks (lib %llu / full %llu / sparse %llu), 6 datagrams lost, the 96 epochs named, "
           "resent backwards, stream byte-exact\n", N, (unsigned long long)enc.counts[0],
           (unsigned long long)enc.counts[1], (unsigned long long)enc.counts[2]);
    close(tx); close(rx);
    hdgl_decoder_free(&dec);

    /* Mode 3: cascades of recent ladders round-trip exactly */
    {
        enum { M = 4000 };
        uint8_t *cs = make_stream_dual(L, M, 0.6, 0.8, 11);
        hdgl_encoder_t e3; hdgl_decoder_t d3;
        sink_t s3 = { malloc(M * HDGL_TICK_BYTES), 0, M };
        assert(hdgl_encoder_init(&e3, L) == 0 && hdgl_decoder_init(&d3, L, sink_emit, &s3) == 0);
        hdgl_item_t b[HDGL_BATCH];
        for (int i = 0; i < M; i += HDGL_BATCH) {
            for (int j = 0; j < HDGL_BATCH; j++) hdgl_encode(&e3, cs + (size_t)(i + j) * HDGL_TICK_BYTES, &b[j]);
            size_t l = hdgl_pack_items(&e3.clock, b, HDGL_BATCH, dg, sizeof dg);
            assert(hdgl_decode(&d3, dg, l));
        }
        assert(s3.n == M && memcmp(s3.buf, cs, (size_t)M * HDGL_TICK_BYTES) == 0 && e3.counts[HDGL_MODE_DUAL] > 0);
        printf("PASS: %d ticks with cascades: %llu went as Mode 3 (20 B), byte-exact\n", M,
               (unsigned long long)e3.counts[HDGL_MODE_DUAL]);
        hdgl_encoder_free(&e3); hdgl_decoder_free(&d3); free(cs); free(s3.buf);
    }

    /* flip every bit of every header in one datagram, and every payload bit */
    long hdr = 0, hdr_ref = 0, body = 0, body_ref = 0;
    hdgl_encoder_t e2;
    uint8_t *s16 = NULL;
    for (uint64_t seed = 3; seed < 35; seed++) {          /* 32 different datagrams */
    free(s16);
    assert(hdgl_encoder_init(&e2, L) == 0);
    s16 = make_stream_dual(L, HDGL_BATCH, 0.5, 0.5, seed);
    hdgl_item_t b16[HDGL_BATCH];
    for (int i = 0; i < HDGL_BATCH; i++) hdgl_encode(&e2, s16 + i * HDGL_TICK_BYTES, &b16[i]);
    size_t len = hdgl_pack_items(&e2.clock, b16, HDGL_BATCH, dg, sizeof dg);
    size_t off = 0;
    for (int t = 0; t < HDGL_BATCH; t++) {
        size_t extra = b16[t].mode == HDGL_MODE_FULL7 ? 56 : b16[t].mode == HDGL_MODE_SPARSE ? 4 : 0;
        size_t span = 16 + extra;                       /* header and its payload */
        for (size_t bit = 0; bit < span * 8; bit++) {
            uint8_t bad[HDGL_DATAGRAM_MAX];
            memcpy(bad, dg, len);
            bad[off + bit / 8] ^= (uint8_t)(1u << (bit % 8));
            sink_t s2 = { malloc(HDGL_BATCH * HDGL_TICK_BYTES), 0, HDGL_BATCH };
            hdgl_decoder_t d2;
            assert(hdgl_decoder_init(&d2, L, sink_emit, &s2) == 0);
            bool refused = !hdgl_decode(&d2, bad, len) || d2.next_k < HDGL_BATCH;
            if (bit < 128) { hdr++; hdr_ref += refused; } else { body++; body_ref += refused; }
            if (!refused) fprintf(stderr, "  not refused: tick %d (mode %d) bit %zu\n", t, b16[t].mode, bit);
            hdgl_decoder_free(&d2); free(s2.buf);
        }
        off += 16 + extra;
    }
    hdgl_encoder_free(&e2);
    }
    printf("PASS: header bit flips refused %ld / %ld; payload bit flips (floats, numbers) refused %ld / %ld\n",
           hdr_ref, hdr, body_ref, body);
    assert(hdr_ref == hdr && body_ref == body);
    hdgl_encoder_free(&enc);
    free(stream); free(s16); free(sink.buf);
}

/* Compact datagrams: round trip with losses and reordering, then every
 * single-bit flip of 32 whole datagrams. */
static void selftest_compact(const hdgl_library_t *L) {
    hdgl_wire_compact = true;
    enum { M = 4000 };
    lat_frac = 0.5;
    uint8_t *cs = make_stream_dual(L, M, 0.5, 0.5, 13);
    lat_frac = 0;
    hdgl_encoder_t e; hdgl_decoder_t d;
    sink_t sk = { malloc(M * HDGL_TICK_BYTES), 0, M };
    assert(hdgl_encoder_init(&e, L) == 0 && hdgl_decoder_init(&d, L, sink_emit, &sk) == 0);
    static hdgl_item_t it[M];
    for (int i = 0; i < M; i++) hdgl_encode(&e, cs + (size_t)i * HDGL_TICK_BYTES, &it[i]);
    uint8_t dg[HDGL_DATAGRAM_MAX];
    size_t wire = 0;
    for (int i = 0; i < M; i += HDGL_BATCH) {                       /* every 5th held back */
        if ((i / HDGL_BATCH) % 5 == 2) continue;
        size_t l = hdgl_pack_compact(&e.clock, it + i, HDGL_BATCH, dg, sizeof dg);
        wire += l;
        assert(hdgl_decode(&d, dg, l));
    }
    for (int i = M - HDGL_BATCH; i >= 0; i -= HDGL_BATCH) {          /* then sent backwards */
        if ((i / HDGL_BATCH) % 5 != 2) continue;
        size_t l = hdgl_pack_compact(&e.clock, it + i, HDGL_BATCH, dg, sizeof dg);
        wire += l;
        assert(hdgl_decode(&d, dg, l));
    }
    assert(sk.n == M && memcmp(sk.buf, cs, (size_t)M * HDGL_TICK_BYTES) == 0);
    printf("PASS: compact: %d ticks (lib %llu / full %llu / sparse %llu / dual %llu), 1 datagram in 5 late and "
           "reversed, byte-exact, %.1f B/tick\n", M, (unsigned long long)e.counts[0], (unsigned long long)e.counts[1],
           (unsigned long long)e.counts[2], (unsigned long long)e.counts[3], (double)wire / M);
    hdgl_encoder_free(&e); hdgl_decoder_free(&d); free(cs); free(sk.buf);

    long flips = 0, refused_n = 0;
    for (uint64_t seed = 3; seed < 35; seed++) {
        hdgl_encoder_t e2;
        assert(hdgl_encoder_init(&e2, L) == 0);
        uint8_t *s16 = make_stream_dual(L, HDGL_BATCH, 0.5, 0.5, seed);
        hdgl_item_t b16[HDGL_BATCH];
        for (int i = 0; i < HDGL_BATCH; i++) hdgl_encode(&e2, s16 + i * HDGL_TICK_BYTES, &b16[i]);
        size_t len = hdgl_pack_compact(&e2.clock, b16, HDGL_BATCH, dg, sizeof dg);
        for (size_t bit = 0; bit < len * 8; bit++) {
            uint8_t bad[HDGL_DATAGRAM_MAX];
            memcpy(bad, dg, len);
            bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            sink_t s2 = { malloc(HDGL_BATCH * HDGL_TICK_BYTES), 0, HDGL_BATCH };
            hdgl_decoder_t d2;
            assert(hdgl_decoder_init(&d2, L, sink_emit, &s2) == 0);
            bool refused = !hdgl_decode(&d2, bad, len) || d2.next_k < HDGL_BATCH;
            flips++; refused_n += refused;
            if (!refused) fprintf(stderr, "  compact not refused: bit %zu\n", bit);
            hdgl_decoder_free(&d2); free(s2.buf);
        }
        hdgl_encoder_free(&e2); free(s16);
    }
    printf("PASS: compact: bit flips refused %ld / %ld\n", refused_n, flips);
    assert(refused_n == flips);
    hdgl_wire_compact = false;
}

/* Traffic-shaped bytes as analog carrier ticks: new words, exact repeats of
 * earlier words, and repeats with 1-4 nibbles moved (an ID, a port). */
static uint8_t *make_traffic(size_t count, uint64_t seed, uint8_t **words) {
    uint8_t *s = malloc(count * HDGL_TICK_BYTES), *w = malloc(count * HDGL_WORD);
    rng = seed;
    for (size_t i = 0; i < count; i++) {
        uint8_t *x = w + i * HDGL_WORD;
        double u = unit();
        if (i < 8 || u < 0.3) {
            for (int b = 0; b < HDGL_WORD; b++) x[b] = (uint8_t)xs();
        } else {
            size_t back = 1 + xs() % (i < 4000 ? i : 4000);
            memcpy(x, x - back * HDGL_WORD, HDGL_WORD);
            if (u < 0.7) { int n = 1 + (int)(xs() % 4); while (n--) x[xs() % HDGL_WORD] ^= (uint8_t)(1u << (xs() % 8)); }
        }
        hdgl_carrier_tick(x, s + i * HDGL_TICK_BYTES);
    }
    *words = w;
    return s;
}

/* Real analog: every level reads back exactly after its amplitude wanders
 * +-1.5% and its delay +-5 degrees; then the living analog library, identical
 * at both ends with datagrams late and reversed, and every bit flip of a
 * datagram of moved-rung ticks refused. */
static void selftest_learn(const hdgl_library_t *L) {
    {
        long ok = 0, total = 0;
        rng = 99;
        for (int i = 0; i < 20000; i++) {
            uint8_t w[HDGL_WORD], back[HDGL_WORD], t[HDGL_TICK_BYTES];
            for (int b = 0; b < HDGL_WORD; b++) w[b] = (uint8_t)xs();
            hdgl_carrier_tick(w, t);
            float v[14];
            memcpy(v, t, sizeof v);
            for (int k = 0; k < 7; k++) v[k] *= (float)(1.0 + 0.03 * (unit() - 0.5));         /* +-1.5% */
            for (int k = 7; k < 14; k++) v[k] += (float)(0.1745 * (unit() - 0.5) * 2 * 0.5); /* +-5 deg */
            memcpy(t, v, sizeof v);
            total++; ok += hdgl_carrier_read(t, back) && !memcmp(back, w, HDGL_WORD);
        }
        printf("PASS: analog carrier: %ld / %ld ticks read back exactly after +-1.5%% amplitude and +-5 deg delay noise\n",
               ok, total);
        assert(ok == total);
    }
    hdgl_wire_compact = true; hdgl_learn = true;
    enum { M = 20000 };
    uint8_t *words;
    uint8_t *ts = make_traffic(M, 21, &words);
    hdgl_encoder_t e; hdgl_decoder_t d;
    sink_t sk = { malloc(M * HDGL_TICK_BYTES), 0, M };
    assert(hdgl_encoder_init(&e, L) == 0 && hdgl_decoder_init(&d, L, sink_emit, &sk) == 0);
    static hdgl_item_t it[M];
    for (int i = 0; i < M; i++) hdgl_encode(&e, ts + (size_t)i * HDGL_TICK_BYTES, &it[i]);
    uint8_t dg[HDGL_DATAGRAM_MAX];
    size_t wire = 0;
    for (int pass = 0; pass < 2; pass++)
        for (int i = pass ? M - HDGL_BATCH : 0; pass ? i >= 0 : i < M; i += pass ? -HDGL_BATCH : HDGL_BATCH) {
            if (((i / HDGL_BATCH) % 7 == 3) != pass) continue;       /* 1 in 7 late, reversed */
            size_t l = hdgl_pack_compact(&e.clock, it + i, HDGL_BATCH, dg, sizeof dg);
            wire += l;
            assert(hdgl_decode(&d, dg, l));
        }
    assert(sk.n == M);
    long same = 0;
    for (int i = 0; i < M; i++) {                             /* the content is the readout */
        uint8_t back[HDGL_WORD];
        same += hdgl_carrier_read(sk.buf + (size_t)i * HDGL_TICK_BYTES, back) && !memcmp(back, words + (size_t)i * HDGL_WORD, HDGL_WORD);
    }
    assert(same == M);
    assert(hdgl_session_genome(L, &e.traffic) == hdgl_session_genome(L, &d.traffic));
    printf("PASS: living analog library: %d ticks (%llu follow a run, %llu read as known, %llu moved rungs, %llu read as a structure, "
           "%llu new), late and reversed, every reading exact, both libraries identical, %.2f wire B per traffic byte\n",
           M, (unsigned long long)e.learned[4], (unsigned long long)e.learned[0], (unsigned long long)e.learned[1], (unsigned long long)e.learned[2],
           (unsigned long long)e.learned[3], (double)wire / (M * HDGL_WORD));
    hdgl_encoder_free(&e); hdgl_decoder_free(&d); free(sk.buf);

    long flips = 0, refused_n = 0;
    hdgl_encoder_t e2;
    assert(hdgl_encoder_init(&e2, L) == 0);
    hdgl_item_t b[HDGL_BATCH];
    for (int i = 0; i < HDGL_BATCH; i++) {                   /* 4 new, then moved copies of them */
        uint8_t w[HDGL_WORD], t[HDGL_TICK_BYTES];
        memcpy(w, words + (i % 4) * HDGL_WORD, HDGL_WORD);
        if (i >= 4) w[i % HDGL_WORD] ^= 0x31;
        hdgl_carrier_tick(w, t);
        hdgl_encode(&e2, t, &b[i]);
    }
    size_t len = hdgl_pack_compact(&e2.clock, b, HDGL_BATCH, dg, sizeof dg);
    for (size_t bit = 0; bit < len * 8; bit++) {
        uint8_t bad[HDGL_DATAGRAM_MAX];
        memcpy(bad, dg, len);
        bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        sink_t s2 = { malloc(HDGL_BATCH * HDGL_TICK_BYTES), 0, HDGL_BATCH };
        hdgl_decoder_t d2;
        assert(hdgl_decoder_init(&d2, L, sink_emit, &s2) == 0);
        bool refused = !hdgl_decode(&d2, bad, len) || d2.next_k < HDGL_BATCH;
        flips++; refused_n += refused;
        if (!refused) fprintf(stderr, "  learn not refused: bit %zu\n", bit);
        hdgl_decoder_free(&d2); free(s2.buf);
    }
    printf("PASS: living analog library: a datagram of %zu B (%llu moved-rung ticks), bit flips refused %ld / %ld\n",
           len, (unsigned long long)e2.learned[1], refused_n, flips);
    assert(refused_n == flips);
    hdgl_encoder_free(&e2);
    free(ts); free(words);
    hdgl_wire_compact = false; hdgl_learn = false;
}

typedef struct { const uint8_t *s; size_t n, i; } src_t;
static bool src_next(void *ctx, uint8_t tick[HDGL_TICK_BYTES]) {
    src_t *s = ctx;
    if (s->i >= s->n) return false;
    memcpy(tick, s->s + s->i++ * HDGL_TICK_BYTES, HDGL_TICK_BYTES);
    return true;
}

static void bench(const hdgl_library_t *L, size_t ticks, unsigned withhold) {
    static const struct { const char *name; double hit, dual, lat; } mix[] = {
        {"all novel", 0.0, 0.0, 0}, {"50% library", 0.5, 0.0, 0}, {"90% library", 0.9, 0.0, 0},
        {"99% library", 0.99, 0.0, 0}, {"50% lib+cascade", 0.5, 0.9, 0}, {"50% lib+lattice", 0.5, 0, 1.0},
        {"all lattice", 0, 0, 1.0}};
    printf("%-16s %11s %7s %15s %8s %8s %7s %6s\n", "mix", "ticks/s", "B/tick", "lib/sp/dual/full", "withheld",
           "resent", "dg/call", "exact");
    for (size_t m = 0; m < sizeof mix / sizeof mix[0]; m++) {
        lat_frac = mix[m].lat;
        uint8_t *stream = make_stream_dual(L, ticks, mix[m].hit, mix[m].dual, 7);
        lat_frac = 0;
        uint64_t want = fnv(1469598103934665603ULL, stream, ticks * HDGL_TICK_BYTES);
        int rx = socket(AF_INET, SOCK_DGRAM, 0), tx = socket(AF_INET, SOCK_DGRAM, 0), big = 8 << 20;
        setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
        setsockopt(tx, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t al = sizeof a;
        bind(rx, (struct sockaddr *)&a, sizeof a);
        getsockname(rx, (struct sockaddr *)&a, &al);
        int pfd[2];
        if (pipe(pfd) != 0) return;
        pid_t pid = fork();
        if (pid == 0) {
            hash_t h = { 1469598103934665603ULL, 0 };
            hdgl_rx_stats_t rs;
            hdgl_rx_run(rx, L, hash_emit, &h, &rs);
            if (write(pfd[1], &h, sizeof h) != (ssize_t)sizeof h) _exit(1);
            _exit(0);
        }
        close(rx);
        src_t src = { stream, ticks, 0 };
        hdgl_tx_stats_t st;
        hdgl_tx_run(tx, &a, L, src_next, &src, withhold, &st);
        hash_t got = {0, 0};
        if (read(pfd[0], &got, sizeof got) != (ssize_t)sizeof got) got.n = 0;
        waitpid(pid, NULL, 0);
        close(tx); close(pfd[0]); close(pfd[1]);
        printf("%-16s %11.0f %7.1f %3.0f/%.0f/%.0f/%.0f %8llu %8llu %7.1f %6s\n", mix[m].name,
               (double)st.ticks / st.seconds, (double)st.wire_bytes / (double)st.ticks,
               100.0 * (double)st.counts[0] / (double)ticks, 100.0 * (double)st.counts[2] / (double)ticks,
               100.0 * (double)st.counts[3] / (double)ticks, 100.0 * (double)st.counts[1] / (double)ticks,
               (unsigned long long)st.withheld, (unsigned long long)st.resent,
               (double)st.datagrams / (double)(st.syscalls ? st.syscalls : 1), got.h == want && got.n == ticks ? "yes" : "NO");
        free(stream);
    }
}

int main(int argc, char **argv) {
    const char *libpath = NULL;
    bool do_bench = false;
    size_t ticks = 200000;
    unsigned withhold = 0;
    const char *gen = NULL;          /* --gen FILE: write a test stream of ticks and stop */
    double hit = 0.9, dual = 0.0;
    bool compact = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--library") && i + 1 < argc) libpath = argv[++i];
        else if (!strcmp(argv[i], "--bench")) do_bench = true;
        else if (!strcmp(argv[i], "--ticks") && i + 1 < argc) ticks = (size_t)atol(argv[++i]);
        else if (!strcmp(argv[i], "--withhold-every") && i + 1 < argc) withhold = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--gen") && i + 1 < argc) gen = argv[++i];
        else if (!strcmp(argv[i], "--hit") && i + 1 < argc) hit = atof(argv[++i]);
        else if (!strcmp(argv[i], "--dual") && i + 1 < argc) dual = atof(argv[++i]);
        else if (!strcmp(argv[i], "--compact")) compact = true;
        else if (!strcmp(argv[i], "--lattice") && i + 1 < argc) lat_frac = atof(argv[++i]);
    }
    run_hdgl_self_verification();
    hdgl_library_t L;
    if ((libpath ? hdgl_library_load(&L, libpath) : hdgl_library_builtin(&L, 300)) != 0) {
        fprintf(stderr, "cannot load the library\n");
        return 1;
    }
    if (gen) {
        uint8_t *s = make_stream_dual(&L, ticks, hit, dual, 7);
        FILE *f = fopen(gen, "wb");
        if (!f || fwrite(s, HDGL_TICK_BYTES, ticks, f) != ticks) { perror(gen); return 1; }
        fclose(f);
        return 0;
    }
    printf("library: %u structures (%s)\n", L.count, libpath ? libpath : "built-in unit ladders");
    selftest(&L);
    selftest_compact(&L);
    selftest_learn(&L);
    hdgl_wire_compact = compact;
    if (do_bench) bench(&L, ticks, withhold);
    hdgl_library_free(&L);
    return 0;
}
