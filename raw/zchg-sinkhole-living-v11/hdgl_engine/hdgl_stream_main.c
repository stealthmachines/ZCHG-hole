/* hdgl_stream - the engine's command line:
 *   hdgl_stream index <discoveries.jsonl> <cache>
 *   hdgl_stream send  <ip:port> <ticks-file|-> [--library <cache>] [--pace <ticks/s>|auto]
 *   hdgl_stream send  wait:<ip:port> ...    (bind there; send to whoever says hello)
 *   hdgl_stream recv  <ip:port> <out-file|->   [--library <cache>] [--hello <ip:port>]
 * --hello is for a receiver behind NAT: it greets the sender first.
 * A ticks file is a run of 56-byte ladder ticks (7 float32 amplitudes, then
 * 7 float32 delays). Both ends must use the same library cache; without one
 * they use the built-in unit RC ladders n = 1..300. */
#define _POSIX_C_SOURCE 200809L
#include "hdgl_stream.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int parse_addr(const char *s, struct sockaddr_in *a) {
    char host[64];
    const char *c = strrchr(s, ':');
    if (!c || (size_t)(c - s) >= sizeof host) return -1;
    memcpy(host, s, (size_t)(c - s)); host[c - s] = 0;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(c + 1));
    return inet_pton(AF_INET, host, &a->sin_addr) == 1 ? 0 : -1;
}

static bool read_tick(void *ctx, uint8_t tick[HDGL_TICK_BYTES]) {
    return fread(tick, 1, HDGL_TICK_BYTES, (FILE *)ctx) == HDGL_TICK_BYTES;
}
static void write_tick(void *ctx, const uint8_t tick[HDGL_TICK_BYTES]) {
    fwrite(tick, 1, HDGL_TICK_BYTES, (FILE *)ctx);
}

/* A pcap capture -> analog carrier ticks (ladder_codec levels, 7 bytes a
 * tick). Each IP packet: a u16 length, then its bytes, zero-padded to whole
 * words. `raw`, if given, gets the same framed bytes, to compare a readout
 * against. Reversible: `hdgl_stream unladder` reads the ticks back. */
static int pcap_to_ticks(const char *in, const char *out, const char *raw) {
    FILE *f = fopen(in, "rb"), *o = fopen(out, "wb"), *rw = raw ? fopen(raw, "wb") : NULL;
    if (raw && !rw) { perror(raw); return 1; }
    if (!f || !o) { perror(f ? out : in); return 1; }
    uint32_t gh[6];
    if (fread(gh, 4, 6, f) != 6 || (gh[0] != 0xa1b2c3d4 && gh[0] != 0xa1b23c4d)) {
        fprintf(stderr, "%s: not a little-endian pcap (tcpdump -w)\n", in);
        return 1;
    }
    uint32_t link = gh[5];
    unsigned skip = link == 1 ? 14 : link == 113 ? 16 : link == 276 ? 20 : (link == 101 || link == 12) ? 0 : 99;
    if (skip == 99) { fprintf(stderr, "link type %u not handled\n", link); return 1; }
    static uint8_t pkt[262144], buf[262144 + 64];
    uint32_t ph[4];
    unsigned long packets = 0, ticks = 0, bytes = 0;
    while (fread(ph, 4, 4, f) == 4) {
        uint32_t cap = ph[2];
        if (cap > sizeof pkt || fread(pkt, 1, cap, f) != cap) break;
        unsigned s = skip;
        if (link == 1 && cap >= 18 && pkt[12] == 0x81 && pkt[13] == 0x00) s += 4;    /* VLAN */
        if (cap <= s) continue;
        uint32_t n = cap - s;
        if (n > 65535) continue;
        uint16_t len = (uint16_t)n;
        memset(buf, 0, sizeof buf);
        memcpy(buf, &len, 2);
        memcpy(buf + 2, pkt + s, n);
        size_t t = (n + 2 + HDGL_WORD - 1) / HDGL_WORD;
        for (size_t w = 0; w < t; w++) {
            uint8_t tick[HDGL_TICK_BYTES];
            hdgl_carrier_tick(buf + w * HDGL_WORD, tick);
            if (fwrite(tick, HDGL_TICK_BYTES, 1, o) != 1) { perror(out); return 1; }
        }
        if (rw && fwrite(buf, HDGL_WORD, t, rw) != t) { perror(raw); return 1; }
        packets++; ticks += t; bytes += n;
    }
    fclose(f);
    if (fclose(o) != 0 || (rw && fclose(rw) != 0)) { perror(out); return 1; }
    printf("%lu packets, %lu IP bytes -> %lu analog ticks (%lu framed bytes)\n", packets, bytes, ticks, ticks * HDGL_WORD);
    return 0;
}

/* carrier ticks -> the bytes their analog values read as */
static int unladder(const char *in, const char *out) {
    FILE *f = fopen(in, "rb"), *o = fopen(out, "wb");
    if (!f || !o) { perror(f ? out : in); return 1; }
    uint8_t tick[HDGL_TICK_BYTES], w[HDGL_WORD];
    unsigned long n = 0, off = 0;
    while (fread(tick, HDGL_TICK_BYTES, 1, f) == 1) {
        if (!hdgl_carrier_read(tick, w)) off++;
        if (fwrite(w, HDGL_WORD, 1, o) != 1) { perror(out); return 1; }
        n++;
    }
    fclose(f);
    if (fclose(o) != 0) { perror(out); return 1; }
    fprintf(stderr, "%lu ticks read, %lu off the ladder\n", n, off);
    return 0;
}

static int usage(void) {
    fprintf(stderr, "usage: hdgl_stream index <discoveries.jsonl> <cache>\n"
                    "       hdgl_stream send [wait:]<ip:port> <ticks-file|-> [--library <cache>] [--pace <ticks/s>|auto] [--wire compact] [--learn <file>]\n"
                    "       hdgl_stream recv <ip:port> <out-file|-> [--library <cache>] [--hello <ip:port>]\n");
    return 2;
}

int main(int argc, char **argv) {
    run_hdgl_self_verification();
    if (argc >= 4 && strcmp(argv[1], "index") == 0) {
        long n = hdgl_library_index(argv[2], argv[3]);
        if (n < 0) { fprintf(stderr, "index failed\n"); return 1; }
        printf("%ld structures indexed into %s\n", n, argv[3]);
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "pcap") == 0) return pcap_to_ticks(argv[2], argv[3], argc >= 5 ? argv[4] : NULL);
    if (argc >= 4 && strcmp(argv[1], "unladder") == 0) return unladder(argv[2], argv[3]);
    if (argc < 4) return usage();
    const char *libpath = NULL, *hello_s = NULL;
    for (int i = 4; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--library")) libpath = argv[i + 1];
        else if (!strcmp(argv[i], "--pace")) hdgl_tx_pace = !strcmp(argv[i + 1], "auto") ? -1 : atof(argv[i + 1]);
        else if (!strcmp(argv[i], "--hello")) hello_s = argv[i + 1];
        else if (!strcmp(argv[i], "--wire")) hdgl_wire_compact = !strcmp(argv[i + 1], "compact");
        else if (!strcmp(argv[i], "--learn")) { hdgl_learn = true; hdgl_learn_path = argv[i + 1]; }
        else return usage();
    }
    hdgl_library_t lib;
    int rc = libpath ? hdgl_library_load(&lib, libpath) : hdgl_library_builtin(&lib, 300);
    if (rc != 0) { fprintf(stderr, "cannot load the library\n"); return 1; }
    struct sockaddr_in addr, hello;
    bool wait_hello = strncmp(argv[2], "wait:", 5) == 0;
    if (parse_addr(argv[2] + (wait_hello ? 5 : 0), &addr) != 0) return usage();
    if (hello_s && parse_addr(hello_s, &hello) != 0) return usage();
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int big = 8 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    if (strcmp(argv[1], "send") == 0) {
        FILE *in = strcmp(argv[3], "-") == 0 ? stdin : fopen(argv[3], "rb");
        if (!in) { perror(argv[3]); return 1; }
        if (wait_hello) {                              /* learn the receiver's outside address */
            if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) { perror("bind"); return 1; }
            char b[16];
            socklen_t sl = sizeof addr;
            ssize_t r;
            while ((r = recvfrom(fd, b, sizeof b, 0, (struct sockaddr *)&addr, &sl)) != 9 || b[0] != 'H') sl = sizeof addr;
            uint64_t g;
            memcpy(&g, b + 1, 8);
            (void)g;                                /* the early acks carry it; the sender checks those */
            char ip[32];
            inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof ip);
            fprintf(stderr, "hello from %s:%u\n", ip, ntohs(addr.sin_port));
        }
        hdgl_tx_stats_t st;
        if (hdgl_tx_run(fd, &addr, &lib, read_tick, in, 0, &st) != 0) return 1;
        fprintf(stderr, "sent %llu ticks in %.2fs (lib %llu, full %llu, sparse %llu, dual %llu), %llu wire bytes, %llu resent, pace %.0f (%s), rtt %.0f ms\n",
                (unsigned long long)st.ticks, st.seconds, (unsigned long long)st.counts[0],
                (unsigned long long)st.counts[1], (unsigned long long)st.counts[2], (unsigned long long)st.counts[3],
                (unsigned long long)st.wire_bytes, (unsigned long long)st.resent, st.pace, st.state, st.rtt * 1e3);
        if (hdgl_learn)
            fprintf(stderr, "analog traffic: %llu follow a known run, %llu read as a known tick, %llu moved rungs, "
                    "%llu read as a structure, %llu new\n", (unsigned long long)st.learned[4],
                    (unsigned long long)st.learned[0], (unsigned long long)st.learned[1],
                    (unsigned long long)st.learned[2], (unsigned long long)st.learned[3]);
    } else if (strcmp(argv[1], "recv") == 0) {
        if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) { perror("bind"); return 1; }
        FILE *out = strcmp(argv[3], "-") == 0 ? stdout : fopen(argv[3], "wb");
        if (!out) { perror(argv[3]); return 1; }
        hdgl_rx_stats_t st;
        if (hdgl_rx_run_hello(fd, hello_s ? &hello : NULL, &lib, write_tick, out, &st) != 0) return 1;
        if (fflush(out) != 0 || ferror(out)) { perror("write"); return 1; }   /* e.g. a full disk */
        fprintf(stderr, "received %llu ticks in %.2fs, %llu refused, %llu asked again\n",
                (unsigned long long)st.ticks, st.seconds, (unsigned long long)st.rejected,
                (unsigned long long)st.asked);
    } else {
        return usage();
    }
    close(fd);
    hdgl_library_free(&lib);
    return 0;
}
