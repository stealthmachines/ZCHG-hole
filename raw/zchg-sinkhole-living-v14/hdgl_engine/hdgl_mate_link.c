/*
 * hdgl_mate_link - two nodes' lattices mated over the internet (hdgl_mate),
 * one way, nothing ever sent again.
 *
 *   hdgl_mate_link send wait:<bind-ip:port> <file> [--M 64 --S 24 --L 16 --R 1] [--pps 2000]
 *   hdgl_mate_link recv <sender-ip:port> <out-file> [--M 64 --S 24 --L 16 --R 1]
 *
 * The receiver says hello (so a home router opens the way back); the sender
 * then sends every group's 16 packets once. Packet:
 *   'W' | group u32 | packet u8 | groups u32 | file bytes u32 | seq u32 | samples
 * Pace (--pps auto): the receiver reports every 100 ms how many packets it
 * has and the highest seq seen ('R' | seq u32 | count u32); the sender cuts
 * its rate 15% when more than 4% went missing and raises it 3% while under
 * 2% (the loss the lattice absorbs), as v8's pace did. Only that count goes back; no data is resent.
 * The receiver puts back the packets that arrived; its lattice settles on
 * the wave that fits them, and the data is read from its strands' phases.
 * Every step's wave sums to zero. Both ends share the lattice reference.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hdgl_mate.h"
#include <arpa/inet.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define P 16
#define G 64
#define HDR 18

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

static int parse(const char *s, struct sockaddr_in *a) {
    char h[64]; const char *c = strrchr(s, ':');
    if (!c || c - s >= 63) return -1;
    memcpy(h, s, (size_t)(c - s)); h[c - s] = 0;
    memset(a, 0, sizeof *a); a->sin_family = AF_INET; a->sin_port = htons((uint16_t)atoi(c + 1));
    return inet_pton(AF_INET, h, &a->sin_addr) == 1 ? 0 : -1;
}

static unsigned get_bits(const uint8_t *d, size_t n, size_t bit, int k) {
    unsigned v = 0;
    for (int i = 0; i < k; i++, bit++) v |= (unsigned)((bit / 8 < n ? d[bit / 8] >> (bit % 8) : 0) & 1) << i;
    return v;
}
static void put_bits(uint8_t *d, size_t n, size_t bit, int k, unsigned v) {
    for (int i = 0; i < k; i++, bit++) if (bit / 8 < n && (v >> i & 1)) d[bit / 8] |= (uint8_t)(1u << (bit % 8));
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: see the top of hdgl_mate_link.c\n"); return 1; }
    int M = 64, S = 20, L = 16, R = 8; double pps = 2000; bool autopace = false;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--M")) M = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--S")) S = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--L")) L = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--R")) R = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--pps")) { if (!strcmp(argv[i + 1], "auto")) autopace = true; else pps = atof(argv[i + 1]); }
    }
    static hdgl_mate_t w;
    if (M % P || hdgl_mate_init(&w, M, S, L, R) != 0) { fprintf(stderr, "bad shape\n"); return 1; }
    const int SB = S * w.bits;                                       /* bits a step */
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int big = 8 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    const size_t per = (size_t)G * (size_t)M / P;                    /* samples a packet */
    uint8_t pkt[HDR + G * MATE_MAXM / P];

    if (!strcmp(argv[1], "send")) {
        const char *b = strncmp(argv[2], "wait:", 5) ? argv[2] : argv[2] + 5;
        struct sockaddr_in me, peer; socklen_t pl = sizeof peer;
        if (parse(b, &me) || bind(fd, (struct sockaddr *)&me, sizeof me)) { perror(b); return 1; }
        FILE *f = fopen(argv[3], "rb");
        if (!f) { perror(argv[3]); return 1; }
        fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
        uint8_t *d = malloc((size_t)n + 1);
        if (fread(d, 1, (size_t)n, f) != (size_t)n) return 1;
        fclose(f);
        size_t syms = ((size_t)n * 8 + (size_t)SB - 1) / (size_t)SB;   /* steps */
        uint32_t groups = (uint32_t)((syms + G - 1) / G), len = (uint32_t)n;
        fprintf(stderr, "send: waiting for the receiver's hello on %s\n", b);
        for (;;) { ssize_t r = recvfrom(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&peer, &pl); if (r >= 1 && pkt[0] == 'H') break; }
        double t0 = now(), next = t0, pmin = 1e9, pmax = 0;
        uint64_t wire = 0;
        uint32_t seq = 0, rep_seq = 0, rep_cnt = 0;
        if (autopace) pps = 1000;
        /* D groups at a time, sent packet-major: consecutive packets belong to
         * different groups, so a burst of lost packets takes one packet from
         * each of many groups instead of many from one. The internet drops
         * packets in runs of hundreds when a queue overflows, so D is wide. */
        enum { D = 512 };
        static int8_t xs[D][G][MATE_MAXM];
        for (uint32_t g0 = 0; g0 < groups; g0 += D) {
            uint32_t nd = groups - g0 < D ? groups - g0 : D;
            for (uint32_t gi = 0; gi < nd; gi++)
                for (int j = 0; j < G; j++) {
                    size_t s = (size_t)(g0 + gi) * G + (size_t)j;
                    unsigned sym[MATE_MAXS];
                    for (int k = 0; k < S; k++) {
                        unsigned v = s < syms ? get_bits(d, (size_t)n, s * (size_t)SB + (size_t)k * (size_t)w.bits, w.bits) : 0;
                        sym[k] = v;
                    }
                    hdgl_mate_encode(&w, s, sym, xs[gi][j]);
                }
            if (next < now()) next = now();          /* the encoding took time: no catch-up burst */
            for (int p = 0; p < P; p++)
                for (uint32_t gi = 0; gi < nd; gi++) {
                    uint32_t g = g0 + gi;
                    pkt[0] = 'W'; memcpy(pkt + 1, &g, 4); pkt[5] = (uint8_t)p; memcpy(pkt + 6, &groups, 4); memcpy(pkt + 10, &len, 4);
                    memcpy(pkt + 14, &seq, 4); seq++;
                    if (autopace) {
                        uint8_t rb[16];
                        ssize_t rr;
                        while ((rr = recv(fd, rb, sizeof rb, MSG_DONTWAIT)) == 9) {
                            if (rb[0] != 'R') continue;
                            uint32_t ms, mc; memcpy(&ms, rb + 1, 4); memcpy(&mc, rb + 5, 4);
                            if (ms > rep_seq + 50) {
                                double lost = 1.0 - (double)(mc - rep_cnt) / (double)(ms - rep_seq);
                                if (lost > 0.04) pps *= 0.85; else if (lost < 0.02) pps *= 1.03;
                                if (pps < 200) pps = 200;
                                rep_seq = ms; rep_cnt = mc;
                            }
                        }
                        if (pps < pmin) pmin = pps;
                        if (pps > pmax) pmax = pps;
                    }
                    size_t o = HDR;
                    for (int j = 0; j < G; j++) for (int m = 0; m < M; m++) if ((j * 7 + m) % P == p) pkt[o++] = (uint8_t)xs[gi][j][m];
                    while (now() < next) { struct timespec ts = { 0, 200000 }; nanosleep(&ts, NULL); }
                    next += 1.0 / pps;
                    sendto(fd, pkt, o, 0, (struct sockaddr *)&peer, sizeof peer);
                    wire += o + 28;
                }
        }
        double el = now() - t0;
        fprintf(stderr, "send: %ld B as %u groups (%u packets of %zu B) in %.1f s (%.0f data B/s); %llu wire B (%.2fx); "
                        "%d bits a step; every step's wave sums to zero\n",
                n, groups, groups * P, HDR + per, el, (double)n / el, (unsigned long long)wire, (double)wire / (double)n, SB);
        if (autopace) fprintf(stderr, "send: pace followed the loss reports between %.0f and %.0f packets/s\n", pmin, pmax);
        return 0;
    }

    struct sockaddr_in peer;
    if (parse(argv[2], &peer)) { fprintf(stderr, "bad address\n"); return 1; }
    uint32_t groups = 0, len = 0;
    int8_t *samp = NULL; uint8_t *got = NULL;
    double last = 0, hello = 0, rep = 0;
    uint64_t packets = 0, wire = 0;
    uint32_t maxseq = 0;
    for (;;) {
        double t = now();
        if (packets && t - rep > 0.1) {
            uint8_t rb[9] = { 'R' }; uint32_t c = (uint32_t)packets;
            memcpy(rb + 1, &maxseq, 4); memcpy(rb + 5, &c, 4);
            sendto(fd, rb, 9, 0, (struct sockaddr *)&peer, sizeof peer); rep = t;
        }
        if (!packets && t - hello > 0.1) { sendto(fd, "H", 1, 0, (struct sockaddr *)&peer, sizeof peer); hello = t; }
        if (packets && t - last > 3) break;                              /* the sender is done */
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, 50) <= 0) continue;
        ssize_t r = recv(fd, pkt, sizeof pkt, 0);
        if (r != (ssize_t)(HDR + per) || pkt[0] != 'W') continue;
        uint32_t g; memcpy(&g, pkt + 1, 4);
        if (!samp) {
            memcpy(&groups, pkt + 6, 4); memcpy(&len, pkt + 10, 4);
            samp = calloc((size_t)groups * G * (size_t)M, 1); got = calloc((size_t)groups * P, 1);
        }
        int p = pkt[5];
        if (g >= groups || p >= P) continue;
        { uint32_t sq; memcpy(&sq, pkt + 14, 4); if (sq > maxseq) maxseq = sq; }
        size_t o = HDR;
        for (int j = 0; j < G; j++) for (int m = 0; m < M; m++) if ((j * 7 + m) % P == p) samp[((size_t)g * G + (size_t)j) * (size_t)M + (size_t)m] = (int8_t)pkt[o++];
        got[(size_t)g * P + (size_t)p] = 1;
        packets++; wire += (uint64_t)r + 28; last = now();
    }
    uint8_t *d = calloc(len + 1, 1);
    size_t syms = ((size_t)len * 8 + (size_t)SB - 1) / (size_t)SB, dead = 0;
    for (size_t s = 0; s < syms; s++) {
        size_t g = s / G; int j = (int)(s % G);
        bool have[MATE_MAXM]; int any = 0;
        for (int m = 0; m < M; m++) { have[m] = got[g * P + (size_t)((j * 7 + m) % P)]; any += have[m]; }
        if (!any) { dead++; continue; }                                    /* every packet of its group lost */
        unsigned sym[MATE_MAXS];
        hdgl_mate_decode(&w, s, samp + s * (size_t)M, have, sym);
        for (int k = 0; k < S; k++) {
            unsigned b = sym[k];
            put_bits(d, len, s * (size_t)SB + (size_t)k * (size_t)w.bits, w.bits, b);
        }
    }
    FILE *o = fopen(argv[3], "wb");
    if (!o || fwrite(d, 1, len, o) != len) { perror(argv[3]); return 1; }
    fclose(o);
    fprintf(stderr, "recv: %llu of %u packets arrived (%.2f%% lost, none sent again); %zu symbols with no samples; "
                    "wrote %u B\n", (unsigned long long)packets, groups * P, 100.0 * (1 - (double)packets / (groups * P)), dead, len);
    return 0;
}
