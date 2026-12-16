/* zh_onion_node.c - the daemon side of the onion engine (zh_onion.c): with ZH_ONION=1 this node is a relay for circuits built by its own mesh's clients. */
#define _POSIX_C_SOURCE 200809L
#include "zchg_hole.h"
#include "../include/zh_onion.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
int zh_onion_start(void) {
    const char *on = getenv("ZH_ONION"), *ps = getenv("ZH_ONION_PORT"), *ks = getenv("ZH_ONION_KEY");
    if (!on || atoi(on) == 0) return 0;
    int port = ps && atoi(ps) > 0 && atoi(ps) < 65536 ? atoi(ps) : 9950;
    uint8_t key[32]; size_t n = ks ? strlen(ks) : 0;
    if (n != 64) { fprintf(stderr, "[ZH] onion: ZH_ONION is on but ZH_ONION_KEY is not 64 hex characters (zchg_daemon --onion-key makes one); relay not started\n"); return -1; }
    for (int i = 0; i < 32; i++) {
        int h = hexval(ks[2 * i]), l = hexval(ks[2 * i + 1]); if (h < 0 || l < 0) { fprintf(stderr, "[ZH] onion: ZH_ONION_KEY is not hex; relay not started\n"); return -1; } key[i] = (uint8_t)(h * 16 + l); }
    uint32_t bind_ip = ZH.srv && ZH.srv->local_ip ? ZH.srv->local_ip : 0;
    if (!zh_onion_relay_start(bind_ip, (uint16_t)port, key, bind_ip)) { fprintf(stderr, "[ZH] onion: cannot listen on port %d\n", port); return -1; }
    fprintf(stderr, "[ZH] onion: relay on port %d (layers of the keyed mix; not the Tor network)\n", port);
    return 0;
}
int zh_onion_print_key(void) {
    uint8_t b[32]; FILE *f = fopen("/dev/urandom", "rb"); if (!f || fread(b, 1, 32, f) != 32) { if (f) fclose(f); return 1; } fclose(f);
    for (int i = 0; i < 32; i++) printf("%02x", b[i]); printf("\n"); return 0;
}
