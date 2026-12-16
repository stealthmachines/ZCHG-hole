/* pipe_udp.c - the hybrid (DNA over the counterless dense tunnel, z8.h) over a real UDP link, with the same payload kinds as tools/pipe_bench.py.
 *
 *   sink : pipe_udp sink  <bind-ip> <port> <allow-ip>      only datagrams from <allow-ip> are read; everything else is dropped unread
 *   send : pipe_udp send  <sink-ip> <port> <size> [kind ...]   kinds: random blocklist json-log repeat zeros
 *
 * One datagram = one z8 frame, then an 8-byte trailer: the frame number and the ring step the frame starts at (ORDER DOESN'T MATTER: the frame
 * number puts it in its place in the stream, the start step puts the receiver's ring where the frame was written, so any frame decodes on its own
 * whatever arrived before it; the genome is then fed in frame-number order from a reorder buffer). The datagram length is still the frame length + 8. The two ends of the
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
 * The reverse path is one ack per frame: 'A', the frame number, taken (1) or refused (0), and the number below which every frame has arrived.
 * The genome keeps learning between sessions: PIPE_GENOME=<file> on either end loads it at start and saves it after every run the far end confirmed. A session begins
 * with the genome's fingerprint in the 'R' frame; if the two ends hold the same genome they keep it, if not both start empty (a lost or damaged file costs only the
 * learning). The table is a fixed size, so the genome and its file can only fill, never grow. PIPE_SEED=<n> makes traffic of the same kind with different records.
 * A window of PIPE_WINDOW frames (default 16) is in flight; a frame not acked in time is re-sent byte-for-byte (selective resend); a frame the sink already
 * has is acked again without decoding. PIPE_LOSS / PIPE_SWAP / PIPE_DUP (percent) make the sender drop, reorder and duplicate datagrams, to test that.
 * AUTHENTICATED (pipe_auth.h): PIPE_KEY, the shared secret, is required on both ends. A hello exchange tagged under it gives each session a fresh key; every datagram carries a
 * 12-byte tag under that key and one that does not verify is dropped unread; every frame body is also encrypted (a keystream from the same keyed mix; the lock word stays in the clear). The ring is seeded from the public hello numbers only: it is a synchroniser, not a secret. Libc and libm only. */
#define _GNU_SOURCE
#include "z8.h"
#include "dna.h"
#include "pipe_auth.h"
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
#define SYMSPEC 1378                    /* symbols the encoder may take in one go when the frame may go as raw bytes (datagram = 2 + bytes + 8 + TAGB) */
#define RAWMAX 1378
#define WSLOTS 1024                     /* the reorder window of the sink: frames may arrive in any order and any time within it */
#define WMASK (WSLOTS - 1)
#define SEQM 0x00FFFFFFu
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
#define MTUB 1400                       /* the largest datagram */
#define FRAMEMAX (2 + 4 * Z8D_MAXSTEPS)
static uint8_t g_key[256]; static size_t g_klen;                                  /* the shared secret (PIPE_KEY); never printed */
static uint64_t fnv(const void *p, size_t n, uint64_t h) { const uint8_t *b = p; while (n--) { h ^= *b++; h *= 1099511628211ULL; } return h; }
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static uint8_t *make_kind(const char *kind, size_t size) {
    uint8_t *d = malloc(size + 64); uint64_t r = 0x9E3779B97F4A7C15ULL;
    if (getenv("PIPE_SEED")) r ^= (uint64_t)atoll(getenv("PIPE_SEED")) * 0xD1342543DE82EF95ULL;       /* same kind of traffic, different records */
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
typedef struct { uint32_t seq, step; uint8_t kind; int m, steps, rn; uint16_t sym[MAXSYM]; uint8_t raw[MTUB]; uint8_t zb; uint64_t zn; } slot_t;   /* kind: 0 empty, 1 raw, 2 coded, 3 zero-run */
static slot_t sl[WSLOTS];
static int do_sink(const char *bind_ip, int port, const char *allow) {
    int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, bind_ip, &a.sin_addr);
    int rb = 4 << 20; setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    if (bind(s, (struct sockaddr *)&a, sizeof a)) { perror("bind"); return 1; }
    struct in_addr ok; inet_pton(AF_INET, allow, &ok);
    dna_t R; z8_t base; dna_init(&R, 1); uint8_t ks[KEYB] = {0}, pks[KEYB] = {0}, pub[KEYB] = {0}, pns[8] = {0}, pnr[8] = {0}; int have_ks = 0, have_pend = 0; z8_init(&base, ks, KEYB); const char *gpath = getenv("PIPE_GENOME"); int save_after = 0;
    if (gpath) { int lr = dna_load(&R, gpath); fprintf(stderr, "genome %s: %s (fingerprint %016llx)\n", gpath, lr == 0 ? "loaded" : lr == 1 ? "none yet, starting empty" : "refused, starting empty", (unsigned long long)dna_fingerprint(&R)); }
    dna_commit(&R);
    uint32_t bstep = 0, next = 0, epoch = 0; int broken = 0;
    uint8_t *got = NULL; size_t gn = 0, gcap = 0;
    static uint16_t sym[SYMSPEC + 64]; static uint8_t bad[SYMSPEC + 64], out[70000], buf[2048];
    fprintf(stderr, "sink on %s:%d, allowing only %s\n", bind_ip, port, allow);
    for (;;) {
        struct sockaddr_in from; socklen_t fl = sizeof from; ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n < 1 || from.sin_addr.s_addr != ok.s_addr || n < 3) continue;
        uint8_t rep[48]; size_t rl = 0; char rlab = 0; unsigned lw = (unsigned)(buf[0] | buf[1] << 8);
        if (lw == 0x0000 && buf[2] == 'H') {                                           /* hello: tagged under the shared secret; answered with this end's number, tagged the same way */
            if (n != 3 + 8 + TAGB || !pa_ok(g_key, g_klen, 'H', buf, 11, buf + 11)) continue;
            memcpy(pns, buf + 3, 8); if (!pa_random(pnr, 8)) continue; pa_session(g_key, g_klen, pns, pnr, pks); have_pend = 1;
            uint8_t nn[16]; memcpy(nn, pns, 8); memcpy(nn + 8, pnr, 8); rep[0] = 'B'; memcpy(rep + 1, pnr, 8); pa_tag(g_key, g_klen, 'b', nn, 16, rep + 9); rl = 9 + TAGB;
        } else if (lw == 0x0000 && buf[2] == 'R') {                                   /* a new session: only under the session key of a hello this end answered */
            if (!have_pend || n != 12 + TAGB || !pa_ok(pks, KEYB, 'R', buf, 12, buf + 12)) continue;
            memcpy(ks, pks, KEYB); pa_public(pns, pnr, pub); have_ks = 1; have_pend = 0; rlab = 'a';
            {                               /* a new session: the genome is kept if both ends hold the same one, else both start empty */
            uint64_t sfp; memcpy(&sfp, buf + 4, 8); int keep = sfp == dna_fingerprint(&R);
            if (keep) dna_reset_history(&R); else { dna_free(&R); dna_init(&R, 1); }
            z8_init(&base, pub, KEYB); dna_commit(&R); memset(sl, 0, sizeof sl); gn = 0; bstep = 0; next = 0; broken = 0; epoch = buf[3];
            rep[0] = 'A'; put32(rep + 1, 0xFFFFFFFFu); rep[5] = keep ? 1 : 2; put32(rep + 6, 0); rl = 10; }
        } else if (!have_ks || n < 3 + TAGB || !pa_ok(ks, KEYB, (lw == 0x0000 && buf[2] == 'E' && n == 3 + TAGB) ? 'e' : 'f', buf, (size_t)n - TAGB, buf + n - TAGB)) {
            continue;                                                                  /* no session, or the tag does not verify: dropped unread */
        } else if ((n -= TAGB), lw == 0x0000 && buf[2] == 'E') { uint64_t d = fnv(got, gn, 1469598103934665603ULL), l = broken ? ~0ULL : gn; rep[0] = 'E'; memcpy(rep + 1, &l, 8); memcpy(rep + 9, &d, 8); rl = 17; rlab = 'r'; save_after = gpath && !broken; }
        else if (n >= 11) {
            size_t bl = (size_t)n - 8; uint32_t ws = get32(buf + bl), step = get32(buf + bl + 4), seq = ws & SEQM;
            if ((ws >> 24) != epoch) continue;                                           /* a frame of another run */
            int status = 1, fresh = 0; slot_t *sp = &sl[seq & WMASK];
            if (seq < next || (sp->kind && sp->seq == seq)) status = 1;                  /* already here: ack again, decode nothing */
            else if (seq - next >= WSLOTS) continue;                                     /* beyond the window: dropped, the sender will resend */
            else {
                memset(&sp->kind, 0, 1); sp->seq = seq; sp->step = step; fresh = 1;
                if (bl > (lw ? 2u : 3u)) pa_xor(ks, KEYB, buf + bl, buf + (lw ? 2 : 3), bl - (lw ? 2u : 3u));   /* decrypt in place: the lock word stays in the clear, the rest is ciphertext */
                if (lw == 0xFFFF && bl >= 3 && bl - 2 <= MTUB) { sp->rn = (int)bl - 2; memcpy(sp->raw, buf + 2, (size_t)sp->rn); sp->kind = 1; }
                else if (lw == 0x0000 && buf[2] == 'Z' && bl >= 5) {                      /* a zero-class run: the byte and its length are the face; no ring step, no genome step */
                    uint64_t zn = 0; int sh = 0; size_t i = 4; while (i < bl && sh < 35) { zn |= (uint64_t)(buf[i] & 0x7F) << sh; if (!(buf[i++] & 0x80)) break; sh += 7; }
                    if (zn > 0 && zn <= (1u << 26)) { sp->zb = buf[3]; sp->zn = zn; sp->kind = 3; }
                } else if (lw != 0x0000 && lw != 0xFFFF && step >= bstep && step - bstep <= (uint32_t)WSLOTS * Z8D_MAXSTEPS) {
                    z8_t tmp = base; for (uint32_t d = step - bstep; d; d--) ae4_fire(&tmp.R);   /* put the ring where this frame was written: any frame decodes on its own */
                    int64_t gap; int m = z8d_rx(&tmp, buf, bl, sym, bad, &gap); int taken = m > 0 && gap == 0;
                    for (int i = 0; i < m && taken; i++) if (bad[i]) taken = 0;
                    if (taken) { sp->m = m; memcpy(sp->sym, sym, (size_t)m * 2); sp->steps = (int)((bl - Z8_LOCK) / Z8_STEP); sp->kind = 2; }
                }
                if (!sp->kind) status = 0;
            }
            (void)fresh;
            while (sl[next & WMASK].kind && sl[next & WMASK].seq == next) {                 /* apply in frame order: the genome, and the ring's base, move only here */
                slot_t *q = &sl[next & WMASK]; size_t add = 0; int okap = 1;
                if (q->kind == 1) { size_t u2 = 0; dna_encode(&R, q->raw, (size_t)q->rn, sym, SYMSPEC, &u2); okap = u2 == (size_t)q->rn; add = (size_t)q->rn; memcpy(out, q->raw, add); }
                else if (q->kind == 3) add = (size_t)q->zn;
                else { long nb = dna_decode(&R, q->sym, q->m, out); okap = nb >= 0; add = okap ? (size_t)nb : 0;
                       if (q->step >= bstep) { for (uint32_t d = q->step + (uint32_t)q->steps - bstep; d; d--) ae4_fire(&base.R); bstep = q->step + (uint32_t)q->steps; } }
                if (!okap) { dna_rollback(&R); broken = 1; } else dna_commit(&R);
                if (gn + add > gcap) { gcap = (gn + add) * 2 + 65536; got = realloc(got, gcap); }
                if (q->kind == 3) memset(got + gn, q->zb, add); else memcpy(got + gn, out, add);
                gn += add; q->kind = 0; next++;
            }
            rep[0] = 'A'; put32(rep + 1, ws); rep[5] = (uint8_t)status; put32(rep + 6, (epoch << 24) | next); rl = 10; rlab = 'a';
        }
        if (rl && rlab) { pa_tag(ks, KEYB, rlab, rep, rl, rep + rl); rl += TAGB; }
        if (rl) sendto(s, rep, rl, 0, (struct sockaddr *)&from, fl);
        if (save_after) { save_after = 0; if (dna_save(&R, gpath)) fprintf(stderr, "genome save failed\n"); }   /* after the answer: the sender is not kept waiting */
    }
}

/* ---------------- sender ---------------- */
static int s_sock; static struct sockaddr_in s_to; static uint64_t s_wire_out, s_wire_in, s_retx, s_refused, s_frames;
static int imp_loss, imp_swap, imp_dup; static uint64_t imp_r = 88172645463325252ULL; static uint8_t held[MTUB + 16]; static size_t held_n;
static void raw_send(const uint8_t *b, size_t n) { sendto(s_sock, b, n, 0, (struct sockaddr *)&s_to, sizeof s_to); s_wire_out += n + 28; }
static void send_pkt(const uint8_t *b, size_t n) {                                     /* the data path, with the test impairments */
    if (imp_loss && (int)(xs(&imp_r) % node A) < imp_loss) { s_wire_out += n + 28; return; }
    if (imp_swap && !held_n && (int)(xs(&imp_r) % node A) < imp_swap) { memcpy(held, b, n); held_n = n; return; }
    raw_send(b, n); if (imp_dup && (int)(xs(&imp_r) % node A) < imp_dup) raw_send(b, n);
    if (held_n) { raw_send(held, held_n); held_n = 0; }
}
static uint8_t s_ks[KEYB], s_pub[KEYB], s_ns[8], s_nr[8];                                          /* this session's key and the two hello numbers */
static int chk_B(const uint8_t *r, ssize_t n) { uint8_t nn[16]; if (n != 9 + TAGB) return 0; memcpy(nn, s_ns, 8); memcpy(nn + 8, r + 1, 8);
    if (!pa_ok(g_key, g_klen, 'b', nn, 16, r + 9)) return 0;
    memcpy(s_nr, r + 1, 8); return 1; }
static int chk_A0(const uint8_t *r, ssize_t n) { return n == 10 + TAGB && get32(r + 1) == 0xFFFFFFFFu && pa_ok(s_ks, KEYB, 'a', r, 10, r + 10); }
static int chk_E(const uint8_t *r, ssize_t n) { return n == 17 + TAGB && pa_ok(s_ks, KEYB, 'r', r, 17, r + 17); }
static int xchg(const uint8_t *msg, size_t ml, uint8_t first, uint8_t *rep, size_t cap, int tries, int (*chk)(const uint8_t *, ssize_t)) {   /* control exchange: the reply starting with `first` that verifies */
    for (int t = 0; t < tries; t++) {
        raw_send(msg, ml); if (t) s_retx++;
        double end = now() + 1.5;
        for (;;) { double left = end - now(); if (left <= 0) break; struct pollfd p = { s_sock, POLLIN, 0 };
            if (poll(&p, 1, (int)(left * 1000) + 1) > 0) { ssize_t n = recv(s_sock, rep, cap, 0); if (n > 0 && rep[0] == first && chk(rep, n)) { s_wire_in += (size_t)n + 28; return (int)n; } } }
    }
    return -1;
}
typedef struct { uint8_t buf[MTUB + 16]; size_t len; double sent; int acked, tries; } inf_t;
static inf_t inf[WSLOTS];
static int do_send(const char *ip, int port, size_t size, int nk, char **kinds, const char *ifc) {
    s_sock = socket(AF_INET, SOCK_DGRAM, 0); s_to.sin_family = AF_INET; s_to.sin_port = htons(port); inet_pton(AF_INET, ip, &s_to.sin_addr);
    int W = getenv("PIPE_WINDOW") ? atoi(getenv("PIPE_WINDOW")) : 16; if (W < 1) W = 1; if (W > 512) W = 512;
    imp_loss = getenv("PIPE_LOSS") ? atoi(getenv("PIPE_LOSS")) : 0; imp_swap = getenv("PIPE_SWAP") ? atoi(getenv("PIPE_SWAP")) : 0; imp_dup = getenv("PIPE_DUP") ? atoi(getenv("PIPE_DUP")) : 0;
    printf("window %d frames, loss %d%% swap %d%% dup %d%%\n", W, imp_loss, imp_swap, imp_dup);
    printf("%-10s %9s %8s %9s %11s %9s %8s %7s %s\n", "payload", "data B", "seconds", "KiB/s", "wire B out", "wire/data", "frames", "retx", "result");
    static uint8_t epoch_ctr = 0; dna_t S; dna_init(&S, 1); const char *gpath = getenv("PIPE_GENOME");
    if (gpath) { int lr = dna_load(&S, gpath); printf("genome %s: %s (fingerprint %016llx)\n", gpath, lr == 0 ? "loaded" : lr == 1 ? "none yet, starting empty" : "refused, starting empty", (unsigned long long)dna_fingerprint(&S)); }
    for (int k = 0; k < nk; k++) {
        uint8_t *data = make_kind(kinds[k], size), rep[64], msg[MTUB + 16]; uint64_t n_raw = 0, n_run = 0;
        s_wire_out = s_wire_in = s_retx = s_refused = s_frames = 0; uint64_t rx0 = 0, tx0 = 0, rx1 = 0, tx1 = 0; int have_if = ifc && iface_bytes(ifc, &rx0, &tx0);
        uint8_t epoch = ++epoch_ctr; held_n = 0;
        if (!pa_random(s_ns, 8)) { printf("no random source\n"); return 1; }
        msg[0] = msg[1] = 0; msg[2] = 'H'; memcpy(msg + 3, s_ns, 8); pa_tag(g_key, g_klen, 'H', msg, 11, msg + 11);          /* hello, tagged under the shared secret */
        if (xchg(msg, 11 + TAGB, 'B', rep, sizeof rep, 8, chk_B) < 0) { printf("%-10s no valid answer from the sink (is the key the same on both ends?)\n", kinds[k]); return 1; }
        pa_session(g_key, g_klen, s_ns, s_nr, s_ks); pa_public(s_ns, s_nr, s_pub);
        msg[0] = msg[1] = 0; msg[2] = 'R'; msg[3] = epoch;
        if (gpath) dna_reset_history(&S); else { dna_free(&S); dna_init(&S, 1); }       /* with no genome file every run starts empty, as before */
        dna_commit(&S); uint64_t myfp = dna_fingerprint(&S); memcpy(msg + 4, &myfp, 8); pa_tag(s_ks, KEYB, 'R', msg, 12, msg + 12);
        if (xchg(msg, 12 + TAGB, 'A', rep, sizeof rep, 8, chk_A0) < 0) { printf("%-10s no answer from the sink\n", kinds[k]); return 1; }
        int kept = rep[5] == 1; if (!kept) { dna_free(&S); dna_init(&S, 1); dna_commit(&S); }   /* the sink did not hold the same genome and started empty: so do we */
        { struct pollfd p = { s_sock, POLLIN, 0 }; while (poll(&p, 1, 0) > 0) recv(s_sock, rep, sizeof rep, 0); }
        s_wire_out = s_wire_in = 0; memset(inf, 0, sizeof inf);
        z8_t tx; z8_init(&tx, s_pub, KEYB);
        static uint16_t sym[SYMSPEC + 64]; size_t at = 0; double t0 = now(); int dead = 0; uint32_t seq = 0, lo = 0, steps = 0; double srtt = 0, rto = 0.4;
        while (!dead && (at < size || lo < seq)) {
            while (!dead && at < size && seq - lo < (uint32_t)W) {                       /* build and send the next frame; no waiting for the one before */
                inf_t *f = &inf[seq & WMASK]; uint8_t *b = f->buf; size_t used = 0, fl = 0; int isrun = 0, israw = 0;
                size_t L = 1; while (at + L < size && L < (1u << 26) && data[at + L] == data[at]) L++;
                if (L >= 96) {                                                           /* a zero-class run: one origin frame, the byte and its length in the face */
                    b[0] = b[1] = 0; b[2] = 'Z'; b[3] = data[at]; fl = 4; size_t v = L; do { uint8_t c = v & 0x7F; v >>= 7; b[fl++] = c | (v ? 0x80 : 0); } while (v);
                    used = L; isrun = 1; n_run++;
                } else {
                    size_t chunk = size - at < 20000 ? size - at : 20000; int m = dna_encode(&S, data + at, chunk, sym, SYMSPEC, &used);
                    if (m > MAXSYM && used > RAWMAX) { dna_rollback(&S); m = dna_encode(&S, data + at, chunk, sym, MAXSYM, &used); }
                    int coded = m <= MAXSYM, raw = !coded; size_t cl = 0;
                    if (coded) { int ms = 1; while (z8d_cap(ms) < m) ms++; cl = Z8_LOCK + (size_t)ms * Z8_STEP; if (used <= RAWMAX && 2 + used < cl) raw = 1; }
                    if (!raw) { z8_t before = tx; fl = z8d_tx(&tx, sym, m, b); unsigned lw = (unsigned)(b[0] | b[1] << 8); if (lw == 0x0000 || lw == 0xFFFF) { tx = before; raw = 1; } }
                    if (raw) { b[0] = b[1] = 0xFF; memcpy(b + 2, data + at, used); fl = 2 + used; israw = 1; n_raw++; }
                }
                put32(b + fl, ((uint32_t)epoch << 24) | seq); put32(b + fl + 4, steps); if (fl > (b[0] | b[1] ? 2u : 3u)) pa_xor(s_ks, KEYB, b + fl, b + (b[0] | b[1] ? 2 : 3), fl - (b[0] | b[1] ? 2u : 3u)); pa_tag(s_ks, KEYB, 'f', b, fl + 8, b + fl + 8); f->len = fl + 8 + TAGB;
                if (!isrun && !israw) steps += (uint32_t)((fl - Z8_LOCK) / Z8_STEP);
                dna_commit(&S); at += used;                                              /* the genome moves on at once: the sink feeds its own in frame order */
                f->acked = 0; f->tries = 1; f->sent = now(); s_frames++; send_pkt(f->buf, f->len); seq++;
            }
            double tn = now(), dl = tn + 0.05; for (uint32_t q = lo; q < seq; q++) { inf_t *f = &inf[q & WMASK]; if (!f->acked && f->sent + rto < dl) dl = f->sent + rto; }
            struct pollfd p = { s_sock, POLLIN, 0 }; int ms = (int)((dl - tn) * 1000) + 1; if (ms < 0) ms = 0; poll(&p, 1, ms);
            while (poll(&p, 1, 0) > 0) {
                ssize_t n = recv(s_sock, rep, sizeof rep, 0); if (n != 10 + TAGB || rep[0] != 'A' || !pa_ok(s_ks, KEYB, 'a', rep, 10, rep + 10)) continue;
                uint32_t ws = get32(rep + 1), nx = get32(rep + 6); if ((ws >> 24) != epoch || ((nx >> 24) != epoch)) continue; s_wire_in += 10 + TAGB + 28;
                uint32_t q = ws & SEQM, nxs = nx & SEQM;
                if (q >= lo && q < seq) { inf_t *f = &inf[q & WMASK];
                    if (rep[5] == 1) { if (!f->acked && f->tries == 1) { double sm = now() - f->sent; srtt = srtt > 0 ? 0.875 * srtt + 0.125 * sm : sm; rto = 4 * srtt > 0.2 ? 4 * srtt : 0.2; } f->acked = 1; }
                    else { s_refused++; f->sent = 0; } }
                for (uint32_t r = lo; r < nxs && r < seq; r++) inf[r & WMASK].acked = 1;   /* everything below `next` has arrived, even if its own ack was lost */
                while (lo < seq && inf[lo & WMASK].acked) lo++;
            }
            tn = now(); for (uint32_t q = lo; q < seq && !dead; q++) { inf_t *f = &inf[q & WMASK];
                if (!f->acked && tn - f->sent > rto) { if (++f->tries > 60) { dead = 1; break; } f->sent = tn; s_retx++; send_pkt(f->buf, f->len); } }
        }
        double el = now() - t0; int ok = 0;
        if (!dead) { msg[0] = msg[1] = 0; msg[2] = 'E'; pa_tag(s_ks, KEYB, 'e', msg, 3, msg + 3); int r = xchg(msg, 3 + TAGB, 'E', rep, sizeof rep, 8, chk_E);
            if (r == 17 + TAGB) { uint64_t l, d; memcpy(&l, rep + 1, 8); memcpy(&d, rep + 9, 8); ok = l == size && d == fnv(data, size, 1469598103934665603ULL); } }
        if (have_if) iface_bytes(ifc, &rx1, &tx1);
        if (ok && gpath && dna_save(&S, gpath)) printf("genome save failed\n");
        printf("%-10s %9zu %8.2f %9.1f %11llu %8.3fx %8llu %7llu %s%s", kinds[k], size, el, size / 1024.0 / el, (unsigned long long)s_wire_out, (double)s_wire_out / size,
               (unsigned long long)s_frames, (unsigned long long)s_retx, dead ? "LINK LOST" : ok ? "delivered exactly (length + checksum)" : "MISMATCH", s_refused ? " [refused frames re-sent]" : "");
        printf("  [%llu infinite, %llu zero-run, of %llu frames]", (unsigned long long)n_raw, (unsigned long long)n_run, (unsigned long long)s_frames);
        if (gpath) printf("  genome %s, now %016llx", kept ? "kept" : "reset", (unsigned long long)dna_fingerprint(&S));
        if (have_if) printf("   iface %s: out %llu B, in %llu B", ifc, (unsigned long long)(tx1 - tx0), (unsigned long long)(rx1 - rx0));
        printf("\n"); fflush(stdout); free(data); if (dead || !ok) return 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *pk = getenv("PIPE_KEY"); if (!pk || !*pk) { fprintf(stderr, "PIPE_KEY (the shared secret, the same on both ends) is required\n"); return 1; }
    g_klen = strlen(pk) < sizeof g_key ? strlen(pk) : sizeof g_key; memcpy(g_key, pk, g_klen);
    if (argc >= 5 && !strcmp(argv[1], "sink")) return do_sink(argv[2], atoi(argv[3]), argv[4]);
    if (argc >= 5 && !strcmp(argv[1], "send")) {
        char *def[] = { "random", "blocklist", "json-log", "repeat", "zeros" }; const char *ifc = getenv("PIPE_IFACE");
        return do_send(argv[2], atoi(argv[3]), (size_t)atol(argv[4]), argc > 5 ? argc - 5 : 5, argc > 5 ? argv + 5 : def, ifc);
    }
    fprintf(stderr, "usage: pipe_udp sink <bind-ip> <port> <allow-ip> | pipe_udp send <ip> <port> <size> [kind...]\n"); return 1;
}
