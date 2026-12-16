/* tools/hdgl_bench.c - codec benchmark: the hdgl:// analog-over-digital
 * tunnel codec beside a traditional pipe, on the same bytes.
 *
 *   hdgl_bench                 built-in corpora
 *   hdgl_bench FILE [FILE...]  your own files (each sent twice: cold, then warm)
 *
 * For every corpus it pushes the bytes through three pipes, chunked exactly
 * the way the live daemon chunks a TCP stream (zh_tunnel.c: 255 payload
 * bytes + 1 length byte per 256-byte block):
 *
 *   raw   - a plain TCP pipe: the bytes as they are
 *   zlib  - a traditional compressed pipe: deflate level 6, flushed every
 *           4 KiB read, the way a streaming proxy would (built with -DHAVE_ZLIB)
 *   delta - the earlier hdgl_tunnel codec (hdgl_delta + dict ring, 512-block
 *           ring), round trip verified
 *   step+ladder+wire - STEP words on ladder ticks (hdgl_step.h) inside the
 *           Tafel wire, what the daemon now sends. Before that:
 *   tafel-wire - the Tafel P6/P7 wire alone (hdgl_wire.h):
 *           256-byte frames, 24 per request, request overhead included
 *
 * "delta" counts only that codec's output; "+frame" adds what the
 * daemon used to wrap around every block: the 52-byte zchg frame header and
 * the 16-byte tunnel header, one frame per block. Throughput is CPU-only
 * (no network); the live comparison over a real link is tools/pipe_bench.sh.
 */
#define _GNU_SOURCE
#include "hdgl_tunnel.h"
#include "hdgl_wire.h"
#include "hdgl_step.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

#define FRAME_OVERHEAD (52 + 16)   /* zchg_FRAME_HEADER_SIZE + tun_hdr_t, per DATA frame */
#define RING_BLOCKS 512            /* ZH_TUNNEL_RING_BLOCKS */
#define READ_CHUNK 4096            /* stream_pump_out() read size */

static double now_s(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static uint64_t rng = 0x9E3779B97F4A7C15ULL;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)rng; }

/* ---- corpora ----------------------------------------------------------- */

static uint8_t *make_random(size_t n) {
    uint8_t *b = malloc(n); for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rnd(); return b;
}

static uint8_t *make_blocklist(size_t n) {         /* hosts-file style, like gravity lists */
    static const char *w[] = {"ads","track","pixel","metrics","cdn","stat","beacon","sync","adserver","click"};
    static const char *t[] = {"com","net","io","org","co"};
    uint8_t *b = malloc(n); size_t o = 0; char line[96];
    while (o < n) {
        int l = snprintf(line, sizeof line, "0.0.0.0 %s%u.%s-%s.%s\n", w[rnd() % 10], rnd() % 1000,
                         w[rnd() % 10], w[rnd() % 10], t[rnd() % 5]);
        size_t c = (size_t)l < n - o ? (size_t)l : n - o; memcpy(b + o, line, c); o += c;
    }
    return b;
}

static uint8_t *make_json(size_t n) {              /* API/telemetry style: fixed keys, varying values */
    uint8_t *b = malloc(n); size_t o = 0; char rec[256];
    while (o < n) {
        int l = snprintf(rec, sizeof rec,
            "{\"ts\":%u,\"client\":\"192.168.0.%u\",\"qname\":\"host%u.example.com\",\"qtype\":\"A\","
            "\"status\":\"%s\",\"upstream\":\"1.1.1.1\",\"ms\":%u}\n",
            1765400000u + (unsigned)(o / 200), rnd() % 254 + 1, rnd() % 5000,
            (rnd() & 3) ? "OK" : "BLOCKED", rnd() % 80);
        size_t c = (size_t)l < n - o ? (size_t)l : n - o; memcpy(b + o, rec, c); o += c;
    }
    return b;
}

static uint8_t *make_repeat(size_t n) {            /* the same 64 KiB object fetched again and again */
    uint8_t *seed = make_json(65536), *b = malloc(n);
    for (size_t o = 0; o < n; o += 65536) memcpy(b + o, seed, n - o < 65536 ? n - o : 65536);
    free(seed); return b;
}

static uint8_t *make_zero(size_t n) { return calloc(1, n); }

/* ---- pipes ------------------------------------------------------------- */

typedef struct { size_t wire, framed, blocks; double enc_s, dec_s; int ok; } hdgl_res_t;

static hdgl_res_t run_hdgl(const uint8_t *data, size_t n) {
    static const char secret[] = "hdgl-bench-shared-secret";
    hdgl_tunnel_t tx, rx;
    hdgl_tunnel_init(&tx, secret, sizeof secret - 1, 0xC0FFEEULL, RING_BLOCKS);
    hdgl_tunnel_init(&rx, secret, sizeof secret - 1, 0xC0FFEEULL, RING_BLOCKS);
    hdgl_res_t r = {0, 0, 0, 0, 0, 1};
    size_t max_blocks = (n / READ_CHUNK + 1) * ((READ_CHUNK + 254) / 255);
    uint8_t *wires = malloc(max_blocks * (2 + HDGL_BLOCK_SIZE));
    size_t *lens = malloc(max_blocks * sizeof(size_t));

    double t0 = now_s();
    for (size_t off = 0; off < n; ) {
        size_t rd = n - off < READ_CHUNK ? n - off : READ_CHUNK;
        for (size_t o = 0; o < rd; ) {
            size_t c = rd - o < 255 ? rd - o : 255;
            uint8_t plain[HDGL_BLOCK_SIZE]; memset(plain, 0, sizeof plain);
            plain[0] = (uint8_t)c; memcpy(plain + 1, data + off + o, c);
            size_t atom, w = hdgl_tunnel_send(&tx, plain, wires + r.blocks * (2 + HDGL_BLOCK_SIZE),
                                              2 + HDGL_BLOCK_SIZE, &atom);
            lens[r.blocks++] = w; r.wire += w; r.framed += w + FRAME_OVERHEAD; o += c;
        }
        off += rd;
    }
    r.enc_s = now_s() - t0;

    t0 = now_s();
    size_t out = 0;
    for (size_t i = 0; i < r.blocks; i++) {
        uint8_t plain[HDGL_BLOCK_SIZE];
        if (hdgl_tunnel_recv(&rx, wires + i * (2 + HDGL_BLOCK_SIZE), lens[i], plain) != 0) { r.ok = 0; break; }
        if (out + plain[0] > n || memcmp(plain + 1, data + out, plain[0]) != 0) { r.ok = 0; break; }
        out += plain[0];
    }
    r.dec_s = now_s() - t0;
    if (out != n) r.ok = 0;
    free(wires); free(lens); hdgl_tunnel_free(&tx); hdgl_tunnel_free(&rx);
    return r;
}

/* The Tafel P6/P7 wire (hdgl_wire.h) as the daemon now uses it: 245 stream
 * bytes per 256-byte frame, 24 frames per request. */
typedef struct { size_t wire; double enc_s, dec_s; int ok; } wire_res_t;
static wire_res_t __attribute__((unused)) run_wire(const uint8_t *data, size_t n) {
    static const char secret[] = "hdgl-bench-shared-secret";
    hdgl_wire_t tx, rx;
    hdgl_wire_init(&tx, secret, sizeof secret - 1, 0xC0FFEEULL);
    hdgl_wire_init(&rx, secret, sizeof secret - 1, 0xC0FFEEULL);
    size_t nf = n / HDGL_WIRE_DATA_MAX + 1;
    uint8_t *frames = malloc(nf * HDGL_WIRE_FRAME);
    wire_res_t r = {0, 0, 0, 1};
    double t0 = now_s(); size_t f = 0;
    for (size_t off = 0; off < n; f++) off += hdgl_wire_seal(&tx, data + off, n - off, frames + f * HDGL_WIRE_FRAME);
    r.enc_s = now_s() - t0;
    size_t requests = (f + 23) / 24;
    r.wire = f * HDGL_WIRE_FRAME + requests * FRAME_OVERHEAD;
    t0 = now_s(); size_t out = 0;
    for (size_t i = 0; i < f; i++) {
        uint8_t d[HDGL_WIRE_PAYLOAD];
        int len = hdgl_wire_open(&rx, frames + i * HDGL_WIRE_FRAME, d);
        if (len < 0 || out + (size_t)len > n || memcmp(d, data + out, (size_t)len) != 0) { r.ok = 0; break; }
        out += (size_t)len;
    }
    r.dec_s = now_s() - t0;
    if (out != n) r.ok = 0;
    free(frames);
    return r;
}

/* STEP words on ladder ticks (hdgl_step.h) inside the Tafel wire: what the
 * daemon sends now. Stream read 4 KiB at a time, as from a socket. */
static wire_res_t run_step(const uint8_t *data, size_t n) {
    static const char secret[] = "hdgl-bench-shared-secret";
    hdgl_library_t *ltx = malloc(sizeof *ltx), *lrx = malloc(sizeof *lrx);
    hdgl_library_init(ltx); hdgl_library_init(lrx);
    hdgl_step_dec_t *dec = calloc(1, sizeof *dec);
    hdgl_wire_t tx, rx;
    hdgl_wire_init(&tx, secret, sizeof secret - 1, 7); hdgl_wire_init(&rx, secret, sizeof secret - 1, 7);
    size_t ccap = n + n / 8 + 4096, clen = 0;
    uint8_t *coded = malloc(ccap), *frames = malloc((ccap / HDGL_WIRE_DATA_MAX + 2) * HDGL_WIRE_FRAME), *back = malloc(n + 2 * HDGL_STEP_BLOCK);
    wire_res_t r = {0, 0, 0, 1};
    double t0 = now_s();
    for (size_t off = 0; off < n; off += READ_CHUNK) {
        size_t take = n - off < READ_CHUNK ? n - off : READ_CHUNK;
        clen += hdgl_step_encode(ltx, data + off, take, coded + clen, ccap - clen);
    }
    size_t f = 0;
    for (size_t off = 0; off < clen; f++) off += hdgl_wire_seal(&tx, coded + off, clen - off, frames + f * HDGL_WIRE_FRAME);
    r.enc_s = now_s() - t0;
    r.wire = f * HDGL_WIRE_FRAME + (f + 23) / 24 * FRAME_OVERHEAD;
    t0 = now_s(); size_t out = 0;
    for (size_t i = 0; i < f; i++) {
        uint8_t d[HDGL_WIRE_PAYLOAD];
        int len = hdgl_wire_open(&rx, frames + i * HDGL_WIRE_FRAME, d);
        long k = len < 0 ? -1 : hdgl_step_decode(lrx, dec, d, (size_t)len, back + out, n + 2 * HDGL_STEP_BLOCK - out);
        if (k < 0) { r.ok = 0; break; }
        out += (size_t)k;
    }
    r.dec_s = now_s() - t0;
    if (out != n || memcmp(back, data, n) != 0) r.ok = 0;
    free(ltx); free(lrx); free(dec); free(coded); free(frames); free(back);
    return r;
}

#ifdef HAVE_ZLIB
static size_t run_zlib(const uint8_t *data, size_t n, double *enc_s) {
    z_stream z; memset(&z, 0, sizeof z); deflateInit(&z, 6);
    uint8_t out[READ_CHUNK * 2]; size_t total = 0;
    double t0 = now_s();
    for (size_t off = 0; off < n; off += READ_CHUNK) {
        z.next_in = (uint8_t *)data + off; z.avail_in = (uInt)(n - off < READ_CHUNK ? n - off : READ_CHUNK);
        do { z.next_out = out; z.avail_out = sizeof out; deflate(&z, Z_SYNC_FLUSH); total += sizeof out - z.avail_out; }
        while (z.avail_out == 0);
    }
    *enc_s = now_s() - t0; deflateEnd(&z);
    return total;
}
#endif

static void report(const char *name, const uint8_t *data, size_t n) {
    hdgl_res_t h = run_hdgl(data, n);
    printf("%-22s %8.1f KiB  raw 100.0%%", name, n / 1024.0);
#ifdef HAVE_ZLIB
    double zs; size_t zw = run_zlib(data, n, &zs);
    printf("  zlib %5.1f%% %6.0f MB/s", 100.0 * zw / n, n / zs / 1e6);
#endif
    printf("  delta %5.1f%% (+frame %5.1f%%) %4.0f/%4.0f MB/s %s",
           100.0 * h.wire / n, 100.0 * h.framed / n, n / h.enc_s / 1e6, n / h.dec_s / 1e6,
           h.ok ? "OK" : "FAIL");
    wire_res_t w = run_step(data, n);
    printf("  step+ladder+wire %5.1f%% %4.0f/%4.0f MB/s %s\n", 100.0 * w.wire / n, n / w.enc_s / 1e6, n / w.dec_s / 1e6,
           w.ok ? "OK" : "FAIL");
}

int main(int argc, char **argv) {
    printf("Wire bytes as %% of the original (lower is better). hdgl uses the daemon's own chunking.\n\n");
    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            FILE *f = fopen(argv[i], "rb"); if (!f) { perror(argv[i]); continue; }
            fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
            uint8_t *b = malloc((size_t)n * 2);
            if (fread(b, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(b); continue; }
            fclose(f); memcpy(b + n, b, (size_t)n);
            report(argv[i], b, (size_t)n * 2);
            free(b);
        }
        return 0;
    }
    const size_t N = 1 << 20;
    struct { const char *name; uint8_t *(*make)(size_t); } c[] = {
        {"random (encrypted/zip)", make_random}, {"blocklist text", make_blocklist},
        {"JSON query log", make_json}, {"same 64K object x16", make_repeat}, {"zeros", make_zero},
    };
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) { uint8_t *b = c[i].make(N); report(c[i].name, b, N); free(b); }
    return 0;
}
