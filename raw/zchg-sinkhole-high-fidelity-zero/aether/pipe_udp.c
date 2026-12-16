/* pipe_udp.c - the hybrid (DNA over the counterless dense tunnel, z8.h) over a real UDP link, with the same payload kinds as tools/pipe_bench.py.
 *
 *   sink : pipe_udp sink  <bind-ip> <port> <allow-ip>      only datagrams from <allow-ip> are read; everything else is dropped unread
 *   send : pipe_udp send  <sink-ip> <port> <size> [kind ...]   kinds: random blocklist json-log repeat zeros
 *
 * One datagram = one z8 frame, nothing in front of it (no counter, tag or length; the datagram length is the frame length). The two ends of the
 * lock word are two different states, as the axioms have them (inversion swaps 0 and infinity, A11), and are never a real ring phase:
 *     lock word 0x0000  the ORIGIN frame (A0, X := 0): control. 'R' puts both ends back to the shared seed, 'E' asks the sink for the length and
 *                       checksum of what it took.
 *     lock word 0xFFFF  the INFINITE frame (A11): the bytes that follow are carried as they are. The sender chooses it for a frame whose coded
 *                       form would cost more on the wire than the bytes themselves (data the genome cannot say); both genomes still take the bytes in,
 *                       so the next frame is coded against the same genome. A coded frame whose own lock word is one of these two is sent as an
 *                       infinite frame instead.
 *     any other         a coded dense frame (z8d).
 * Zero is not empty: the origin frame also carries a ZERO-CLASS RUN, 'Z' + a toggle + a byte + a length: the byte and its length are the face of the
 * frame (A9': one class, the face is the information). It moves neither the ring nor the genome, so a run costs the same few bytes whatever its length.
 * ('toggle' alternates per frame taken: it only lets two identical frames in a row be told from one frame sent twice; test harness.)
 * The reverse path is one ack byte per frame: taken (1) or refused (0), the test harness.
 * Stop-and-wait, so goodput is bound by the round trip; the figure to compare is the wire cost per data byte.
 * A frame the sink took whose ack was lost is re-sent byte-for-byte and the sink recognises it by its checksum and acks again without decoding.
 * Libc and libm only. */
#define _GNU_SOURCE
#include "z8.h"
#include "dna.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAXSYM 643                      /* the symbols a coded frame holds */
#define SYMSPEC 1397                    /* symbols the encoder may take in one go when the frame may go as raw bytes */
#define MTUB 1400                       /* the largest datagram */
#define FRAMEMAX (2 + 4 * Z8D_MAXSTEPS)
static uint64_t fnv(const void *p, size_t n, uint64_t h) { const uint8_t *b = p; while (n--) { h ^= *b++; h *= 1099511628211ULL; } return h; }
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static uint8_t *make_kind(const char *kind, size_t size) {
    uint8_t *d = malloc(size + 64); uint64_t r = 0x9E3779B97F4A7C15ULL;
    if (!strcmp(kind, "random")) for (size_t i = 0; i < size; i++) d[i] = (uint8_t)xs(&r);
    else if (!strcmp(kind, "zeros")) memset(d, 0, size);
    else if (!strcmp(kind, "repeat")) { size_t o = size < 65536 ? size : 65536; for (size_t i = 0; i < o; i++) d[i] = (uint8_t)xs(&r); for (size_t i = o; i < size; i++) d[i] = d[i % o]; }
    else {
        static const char *w[] = { "ads", "track", "pixel", "metrics", "cdn", "stat", "beacon", "sync" };
        size_t t = 0; char line[160];
        while (t < size) {
            int n;
            if (!strcmp(kind, "blocklist")) n = snprintf(line, sizeof line, "0.0.0.0 %s%llu.%s.com\n", w[xs(&r) % 8], (unsigned long long)(xs(&r) % 1000), w[xs(&r) % 8]);
            else n = snprintf(line, sizeof line, "{\"client\": \"192.168.0.%llu\", \"qname\": \"host%llu.example.com\", \"qtype\": \"A\", \"status\": \"%s\", \"ms\": %llu}\n",
                              (unsigned long long)(1 + xs(&r) % 254), (unsigned long long)(xs(&r) % 5000), (xs(&r) % 4) ? "OK" : "BLOCKED", (unsigned long long)(xs(&r) % 80));
            for (int i = 0; i < n && t < size; i++) d[t++] = (uint8_t)line[i];
        }
    }
    return d;
}

static int iface_bytes(const char *ifc, uint64_t *rx, uint64_t *tx) {
    FILE *f = fopen("/proc/net/dev", "r"); if (!f) return 0; char l[512]; size_t k = strlen(ifc);
    while (fgets(l, sizeof l, f)) { char *p = l; while (*p == ' ') p++; if (!strncmp(p, ifc, k) && p[k] == ':') {
        unsigned long long v[16]; if (sscanf(p + k + 1, "%llu %*u %*u %*u %*u %*u %*u %*u %llu", &v[0], &v[1]) == 2) { *rx = v[0]; *tx = v[1]; fclose(f); return 1; } } }
    fclose(f); return 0;
}

/* ---------------- sink ---------------- */
static int do_sink(const char *bind_ip, int port, const char *allow) {
    int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, bind_ip, &a.sin_addr);
    if (bind(s, (struct sockaddr *)&a, sizeof a)) { perror("bind"); return 1; }
    struct in_addr ok; inet_pton(AF_INET, allow, &ok);
    dna_t R; z8_t rx; dna_init(&R, 1); z8_init(&rx, "pipe-udp", 8); dna_commit(&R);
    uint8_t *got = NULL; size_t gn = 0, gcap = 0; uint64_t lasthash = 0; int have_last = 0;
    static uint16_t sym[SYMSPEC + 64]; static uint8_t bad[SYMSPEC + 64], out[70000], buf[2048];
    fprintf(stderr, "sink on %s:%d, allowing only %s\n", bind_ip, port, allow);
    for (;;) {
        struct sockaddr_in from; socklen_t fl = sizeof from; ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n < 1 || from.sin_addr.s_addr != ok.s_addr) continue;
        uint8_t rep[24]; size_t rl = 0;
        if (n < 3) continue;
        unsigned lw = (unsigned)(buf[0] | buf[1] << 8);
        if (lw == 0x0000 && buf[2] == 'R') { dna_free(&R); dna_init(&R, 1); z8_init(&rx, "pipe-udp", 8); dna_commit(&R); gn = 0; have_last = 0; rep[0] = 'A'; rep[1] = 1; rl = 2; }
        else if (lw == 0x0000 && buf[2] == 'E') { uint64_t d = fnv(got, gn, 1469598103934665603ULL), l = gn; rep[0] = 'E'; memcpy(rep + 1, &l, 8); memcpy(rep + 9, &d, 8); rl = 17; }
        else {
            uint64_t h = fnv(buf, (size_t)n, 1469598103934665603ULL);
            if (have_last && h == lasthash) { rep[0] = 'A'; rep[1] = 1; rl = 2; }                       /* a repeat of a frame already taken (its ack was lost) */
            else {
                long nb = -1; uint8_t zb = 0; uint64_t zn = 0;
                if (lw == 0x0000 && buf[2] == 'Z' && n >= 6) {                       /* a zero-class run: the byte and its length are the face; no ring step, no genome step */
                    zb = buf[4]; int sh = 0; size_t i = 5; while (i < (size_t)n && sh < 35) { zn |= (uint64_t)(buf[i] & 0x7F) << sh; if (!(buf[i++] & 0x80)) break; sh += 7; }
                    if (zn > 0 && zn <= (1u << 26) && gn + zn <= (1u << 28)) nb = 0; else zn = 0;
                } else if (lw == 0xFFFF) {                                           /* the infinite frame: the bytes as they are, and the genome takes them in */
                    size_t rn = (size_t)n - 3, used2 = 0;
                    if (rn <= sizeof out) { memcpy(out, buf + 3, rn); dna_encode(&R, out, rn, sym, SYMSPEC, &used2); nb = used2 == rn ? (long)rn : -1; }
                } else if (lw != 0x0000) {
                    int64_t gap; int m = z8d_rx(&rx, buf, (size_t)n, sym, bad, &gap); int taken = m > 0;
                    for (int i = 0; i < m && taken; i++) if (bad[i]) taken = 0;
                    nb = taken ? dna_decode(&R, sym, m, out) : -1;
                }
                if (nb < 0) { dna_rollback(&R); rep[0] = 'A'; rep[1] = 0; rl = 2; }
                else {
                    size_t add = zn ? (size_t)zn : (size_t)nb; dna_commit(&R);
                    if (gn + add > gcap) { gcap = (gn + add) * 2 + 65536; got = realloc(got, gcap); }
                    if (zn) memset(got + gn, zb, add); else memcpy(got + gn, out, add);
                    gn += add; lasthash = h; have_last = 1; rep[0] = 'A'; rep[1] = 1; rl = 2;
                }
            }
        }
        sendto(s, rep, rl, 0, (struct sockaddr *)&from, fl);
    }
}

/* ---------------- sender ---------------- */
static int s_sock; static struct sockaddr_in s_to; static uint64_t s_wire_out, s_wire_in, s_retx, s_refused, s_frames;
static int xchg(const uint8_t *msg, size_t ml, uint8_t *rep, size_t cap, int tries) {
    for (int t = 0; t < tries; t++) {
        sendto(s_sock, msg, ml, 0, (struct sockaddr *)&s_to, sizeof s_to); s_wire_out += ml + 28; if (t) s_retx++;
        struct pollfd p = { s_sock, POLLIN, 0 }; if (poll(&p, 1, 1500) > 0) { ssize_t n = recv(s_sock, rep, cap, 0); if (n > 0) { s_wire_in += (size_t)n + 28; return (int)n; } }
    }
    return -1;
}
static int do_send(const char *ip, int port, size_t size, int nk, char **kinds, const char *ifc) {
    s_sock = socket(AF_INET, SOCK_DGRAM, 0); s_to.sin_family = AF_INET; s_to.sin_port = htons(port); inet_pton(AF_INET, ip, &s_to.sin_addr);
    printf("%-10s %9s %8s %9s %11s %9s %8s %7s %s\n", "payload", "data B", "seconds", "KiB/s", "wire B out", "wire/data", "frames", "retx", "result");
    for (int k = 0; k < nk; k++) {
        uint8_t *data = make_kind(kinds[k], size), rep[32], msg[MTUB + 16]; uint64_t n_raw = 0;
        s_wire_out = s_wire_in = s_retx = s_refused = s_frames = 0; uint64_t rx0 = 0, tx0 = 0, rx1 = 0, tx1 = 0; int have_if = ifc && iface_bytes(ifc, &rx0, &tx0);
        msg[0] = msg[1] = 0; msg[2] = 'R'; if (xchg(msg, 3, rep, sizeof rep, 8) < 0) { printf("%-10s no answer from the sink\n", kinds[k]); return 1; }
        s_wire_out = s_wire_in = 0;
        dna_t S; z8_t tx; dna_init(&S, 1); z8_init(&tx, "pipe-udp", 8); dna_commit(&S);
        static uint16_t sym[SYMSPEC + 64]; size_t at = 0; double t0 = now(); int dead = 0; uint8_t tg = 0; uint64_t n_run = 0;
        while (at < size && !dead) {
            size_t used = 0, fl = 0; int r;
            size_t L = 1; while (at + L < size && L < (1u << 26) && data[at + L] == data[at]) L++;
            if (L >= 96) {                                                           /* a zero-class run: one origin frame, the byte and its length in the face */
                msg[0] = msg[1] = 0; msg[2] = 'Z'; msg[3] = tg; msg[4] = data[at]; size_t q = 5; size_t v = L; do { uint8_t c = v & 0x7F; v >>= 7; msg[q++] = c | (v ? 0x80 : 0); } while (v);
                s_frames++; n_run++; r = xchg(msg, q, rep, sizeof rep, 12);
                if (r < 2) { dead = 1; break; }
                if (rep[1] == 1) { at += L; tg ^= 1; } else s_refused++;
                continue;
            }
            size_t chunk = size - at < 20000 ? size - at : 20000; int m = dna_encode(&S, data + at, chunk, sym, SYMSPEC, &used);
            if (m > MAXSYM && used > MTUB - 3) { dna_rollback(&S); m = dna_encode(&S, data + at, chunk, sym, MAXSYM, &used); }
            int coded = m <= MAXSYM; z8_t before = tx; unsigned lw = 1;
            if (coded) { fl = z8d_tx(&tx, sym, m, msg); lw = (unsigned)(msg[0] | msg[1] << 8); }
            s_frames++;
            if (!coded || lw == 0x0000 || lw == 0xFFFF || (used <= MTUB - 3 && 3 + used < fl)) {   /* the infinite frame: cheaper than the coded form, or the coded lock word is one of the two ends */
                tx = before;                                                         /* an infinite frame does not step the ring */
                msg[0] = msg[1] = 0xFF; msg[2] = tg; memcpy(msg + 3, data + at, used); fl = 3 + used; n_raw++;
            }
            r = xchg(msg, fl, rep, sizeof rep, 12);
            if (getenv("PIPE_DEBUG") && (s_frames < 12 || r < 2 || rep[1] != 1)) fprintf(stderr, "frame %llu: at %zu used %zu syms %d len %zu lock %04x ack %d/%d\n", (unsigned long long)s_frames, at, used, m, fl, (unsigned)(msg[0] | msg[1] << 8), r, r >= 2 ? rep[1] : -1);
            if (r < 2) { dead = 1; break; }
            if (rep[1] == 1) { dna_commit(&S); at += used; tg ^= 1; } else { dna_rollback(&S); s_refused++; }
        }
        double el = now() - t0; int ok = 0;
        if (!dead) { msg[0] = msg[1] = 0; msg[2] = 'E'; int r = xchg(msg, 3, rep, sizeof rep, 8);
            if (r == 17) { uint64_t l, d; memcpy(&l, rep + 1, 8); memcpy(&d, rep + 9, 8); ok = l == size && d == fnv(data, size, 1469598103934665603ULL); } }
        if (have_if) iface_bytes(ifc, &rx1, &tx1);
        printf("%-10s %9zu %8.2f %9.1f %11llu %8.3fx %8llu %7llu %s%s", kinds[k], size, el, size / 1024.0 / el, (unsigned long long)s_wire_out, (double)s_wire_out / size,
               (unsigned long long)s_frames, (unsigned long long)s_retx, dead ? "LINK LOST" : ok ? "delivered exactly (length + checksum)" : "MISMATCH", s_refused ? " [refused frames re-encoded]" : "");
        printf("  [%llu infinite, %llu zero-run, of %llu frames]", (unsigned long long)n_raw, (unsigned long long)n_run, (unsigned long long)s_frames);
        if (have_if) printf("   iface %s: out %llu B, in %llu B", ifc, (unsigned long long)(tx1 - tx0), (unsigned long long)(rx1 - rx0));
        printf("\n"); fflush(stdout); dna_free(&S); free(data); if (dead || !ok) return 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 5 && !strcmp(argv[1], "sink")) return do_sink(argv[2], atoi(argv[3]), argv[4]);
    if (argc >= 5 && !strcmp(argv[1], "send")) {
        char *def[] = { "random", "blocklist", "json-log", "repeat", "zeros" }; const char *ifc = getenv("PIPE_IFACE");
        return do_send(argv[2], atoi(argv[3]), (size_t)atol(argv[4]), argc > 5 ? argc - 5 : 5, argc > 5 ? argv + 5 : def, ifc);
    }
    fprintf(stderr, "usage: pipe_udp sink <bind-ip> <port> <allow-ip> | pipe_udp send <ip> <port> <size> [kind...]\n"); return 1;
}
