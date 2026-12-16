/* hdgl_stream - the engine's command line:
 *   hdgl_stream index <discoveries.jsonl> <cache>
 *   hdgl_stream send  <ip:port> <ticks-file|-> [--library <cache>]
 *   hdgl_stream recv  <ip:port> <out-file|->   [--library <cache>]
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

static int usage(void) {
    fprintf(stderr, "usage: hdgl_stream index <discoveries.jsonl> <cache>\n"
                    "       hdgl_stream send <ip:port> <ticks-file|-> [--library <cache>]\n"
                    "       hdgl_stream recv <ip:port> <out-file|-> [--library <cache>]\n");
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
    if (argc < 4) return usage();
    hdgl_library_t lib;
    int rc = (argc >= 6 && strcmp(argv[4], "--library") == 0) ? hdgl_library_load(&lib, argv[5])
                                                               : hdgl_library_builtin(&lib, 300);
    if (rc != 0) { fprintf(stderr, "cannot load the library\n"); return 1; }
    struct sockaddr_in addr;
    if (parse_addr(argv[2], &addr) != 0) return usage();
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int big = 8 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    if (strcmp(argv[1], "send") == 0) {
        FILE *in = strcmp(argv[3], "-") == 0 ? stdin : fopen(argv[3], "rb");
        if (!in) { perror(argv[3]); return 1; }
        hdgl_tx_stats_t st;
        if (hdgl_tx_run(fd, &addr, &lib, read_tick, in, 0, &st) != 0) return 1;
        fprintf(stderr, "sent %llu ticks in %.2fs (lib %llu, full %llu, sparse %llu, dual %llu), %llu wire bytes, %llu resent\n",
                (unsigned long long)st.ticks, st.seconds, (unsigned long long)st.counts[0],
                (unsigned long long)st.counts[1], (unsigned long long)st.counts[2], (unsigned long long)st.counts[3],
                (unsigned long long)st.wire_bytes, (unsigned long long)st.resent);
    } else if (strcmp(argv[1], "recv") == 0) {
        if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) { perror("bind"); return 1; }
        FILE *out = strcmp(argv[3], "-") == 0 ? stdout : fopen(argv[3], "wb");
        if (!out) { perror(argv[3]); return 1; }
        hdgl_rx_stats_t st;
        if (hdgl_rx_run(fd, &lib, write_tick, out, &st) != 0) return 1;
        fflush(out);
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
