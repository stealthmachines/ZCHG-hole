/*
 * hdgl_wave_link - the atom waveform (hdgl_wave) over the internet, one way,
 * nothing ever sent again.
 *
 *   hdgl_wave_link send wait:<bind-ip:port> <file> [--M 16] [--pps 2000] [--nonce N]
 *   hdgl_wave_link recv <sender-ip:port> <out-file> [--M 16] [--nonce N]
 *
 * The receiver says hello (so a home router opens the way back); the sender
 * then sends every group's 8 packets once, at --pps. Packet:
 *   'W' | group u32 | packet u8 | groups u32 | file bytes u32 | samples
 * The receiver puts back the packets that arrived and reads every symbol
 * from the shape of what it has. Both ends share the secret (HDGL_SECRET
 * env, or a built-in test one) and the nonce.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hdgl_wave.h"
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define P 8
#define G 64
#define HDR 14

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
    if (argc < 4) { fprintf(stderr, "usage: see the top of hdgl_wave_link.c\n"); return 1; }
    int M = 16; double pps = 2000; uint64_t nonce = 1;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--M")) M = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--pps")) pps = atof(argv[i + 1]);
        else if (!strcmp(argv[i], "--nonce")) nonce = strtoull(argv[i + 1], NULL, 10);
    }
    const char *secret = getenv("HDGL_SECRET") ? getenv("HDGL_SECRET") : "test cluster secret";
    static hdgl_wave_t w;
    if (M % P || hdgl_wave_init(&w, secret, strlen(secret), nonce, M, 0.995) != 0) { fprintf(stderr, "bad M\n"); return 1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int big = 8 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    const size_t per = (size_t)G * (size_t)M / P;                    /* samples a packet */
    uint8_t pkt[HDR + G * HDGL_WAVE_MAXM / P];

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
        size_t syms = ((size_t)n * 8 + (size_t)w.bits - 1) / (size_t)w.bits;
        uint32_t groups = (uint32_t)((syms + G - 1) / G), len = (uint32_t)n;
        fprintf(stderr, "send: waiting for the receiver's hello on %s\n", b);
        for (;;) { ssize_t r = recvfrom(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&peer, &pl); if (r >= 1 && pkt[0] == 'H') break; }
        static int8_t x[G][HDGL_WAVE_MAXM];
        double t0 = now(), next = t0;
        uint64_t wire = 0;
        for (uint32_t g = 0; g < groups; g++) {
            for (int j = 0; j < G; j++) {
                size_t s = (size_t)g * G + (size_t)j;
                hdgl_wave_encode(&w, s, s < syms ? get_bits(d, (size_t)n, s * (size_t)w.bits, w.bits) : 0, x[j]);
            }
            for (int p = 0; p < P; p++) {
                pkt[0] = 'W'; memcpy(pkt + 1, &g, 4); pkt[5] = (uint8_t)p; memcpy(pkt + 6, &groups, 4); memcpy(pkt + 10, &len, 4);
                size_t o = HDR;
                for (int j = 0; j < G; j++) for (int m = p; m < M; m += P) pkt[o++] = (uint8_t)x[j][m];
                while (now() < next) { struct timespec ts = { 0, 200000 }; nanosleep(&ts, NULL); }
                next += 1.0 / pps;
                sendto(fd, pkt, o, 0, (struct sockaddr *)&peer, sizeof peer);
                wire += o + 28;
            }
        }
        fprintf(stderr, "send: %ld B as %u groups (%u packets of %zu B) in %.1f s; %llu wire B (%.1fx); %d bits a symbol\n",
                n, groups, groups * P, HDR + per, now() - t0, (unsigned long long)wire, (double)wire / (double)n, w.bits);
        return 0;
    }

    struct sockaddr_in peer;
    if (parse(argv[2], &peer)) { fprintf(stderr, "bad address\n"); return 1; }
    uint32_t groups = 0, len = 0;
    int8_t *samp = NULL; uint8_t *got = NULL;
    double last = 0, hello = 0;
    uint64_t packets = 0, wire = 0;
    for (;;) {
        double t = now();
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
        size_t o = HDR;
        for (int j = 0; j < G; j++) for (int m = p; m < M; m += P) samp[((size_t)g * G + (size_t)j) * (size_t)M + (size_t)m] = (int8_t)pkt[o++];
        got[(size_t)g * P + (size_t)p] = 1;
        packets++; wire += (uint64_t)r + 28; last = now();
    }
    uint8_t *d = calloc(len + 1, 1);
    size_t syms = ((size_t)len * 8 + (size_t)w.bits - 1) / (size_t)w.bits, dead = 0;
    for (size_t s = 0; s < syms; s++) {
        size_t g = s / G;
        bool have[HDGL_WAVE_MAXM]; int any = 0;
        for (int m = 0; m < M; m++) { have[m] = got[g * P + (size_t)(m % P)]; any += have[m]; }
        if (!any) { dead++; continue; }                                    /* all 8 packets of its group lost */
        put_bits(d, len, s * (size_t)w.bits, w.bits, hdgl_wave_decode(&w, s, samp + s * (size_t)M, have));
    }
    FILE *o = fopen(argv[3], "wb");
    if (!o || fwrite(d, 1, len, o) != len) { perror(argv[3]); return 1; }
    fclose(o);
    fprintf(stderr, "recv: %llu of %u packets arrived (%.2f%% lost, none sent again); %zu symbols with no samples; "
                    "wrote %u B\n", (unsigned long long)packets, groups * P, 100.0 * (1 - (double)packets / (groups * P)), dead, len);
    return 0;
}
