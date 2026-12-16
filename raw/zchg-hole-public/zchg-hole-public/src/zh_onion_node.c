/* zh_onion_node.c - the daemon side of the onion engine (zh_onion.c): with ZH_ONION=1 this node is a relay for circuits built by its own mesh's clients. */
#define _POSIX_C_SOURCE 200809L
#include "zchg_hole.h"
#include "../include/zh_onion.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../aether/ae4.h"

/* Every node's relay key comes from the cluster secret and the node's address, so a client that shares the secret can build a circuit through any peer without
 * a key being handed around: the cluster secret is the trusted channel the engine asks for. (A typed ZH_ONION_KEY replaces it, but then clients cannot use that relay.) */
static void node_key(uint32_t ip_nbo, uint8_t key[32]) {
    uint8_t t[64]; ae4_mix(ZH.srv->cluster_secret, ZH.srv->secret_len, "zh-onion-node", 13, &ip_nbo, 4, t, 64); memcpy(key, t + 32, 32);
}
int zh_onion_circuits(void) { const char *h = getenv("ZH_ONION_HOPS"); return h && atoi(h) > 0 && ZH.srv && ZH.srv->secret_len > 0; }
/* the path: up to ZH_ONION_HOPS relays from this node's peers, the last one the exit (the tunnel peer when there is one: the public node) */
int zh_onion_dial(uint32_t ip, uint16_t port) {
    if (!zh_onion_circuits()) return -1;
    int want = atoi(getenv("ZH_ONION_HOPS")); if (want > 3) want = 3;
    const char *ps = getenv("ZH_PEERS"), *tp = getenv("ZH_TUNNEL_PEER"), *po = getenv("ZH_ONION_PORT"); uint16_t rport = (uint16_t)((po && atoi(po) > 0) ? atoi(po) : 9950);
    uint32_t peers[16]; int np = 0, me = 0; uint32_t self = ZH.srv->local_ip, exit_ip = 0;
    char list[600]; snprintf(list, sizeof list, "%s", ps ? ps : "");
    for (char *sv, *tok = strtok_r(list, ", ", &sv); tok && np < 16; tok = strtok_r(NULL, ", ", &sv)) { struct in_addr a; if (inet_pton(AF_INET, tok, &a) == 1 && a.s_addr != self) peers[np++] = a.s_addr; }
    (void)me;
    if (tp && *tp) { struct in_addr a; if (inet_pton(AF_INET, tp, &a) == 1) exit_ip = a.s_addr; }
    if (!exit_ip && np) exit_ip = peers[np - 1];
    if (!exit_ip) return -1;
    /* the relays other than the exit, in order. A peer that does not run the relay (or is down) is skipped: each start position is tried until a circuit opens. */
    uint32_t mid[16]; int nm = 0; for (int i = 0; i < np; i++) if (peers[i] != exit_ip) mid[nm++] = peers[i];
    int mh = want - 1 > nm ? nm : want - 1;
    for (int start = 0; start < (mh ? nm : 1); start++) {
        zh_onion_hop_t hops[3]; int n = 0;
        for (int k = 0; k < mh; k++) { uint32_t m = mid[(start + k) % nm]; hops[n].ip = m; hops[n].port = rport; node_key(m, hops[n].key); n++; }
        hops[n].ip = exit_ip; hops[n].port = rport; node_key(exit_ip, hops[n].key); n++;
        int fd = zh_onion_open(hops, n, ip, port, self);
        if (fd >= 0) return fd;
    }
    return -1;
}
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
int zh_onion_start(void) {
    const char *on = getenv("ZH_ONION"), *ps = getenv("ZH_ONION_PORT"), *ks = getenv("ZH_ONION_KEY");
    if (!on || atoi(on) == 0) return 0;
    int port = ps && atoi(ps) > 0 && atoi(ps) < 65536 ? atoi(ps) : 9950;
    uint8_t key[32]; size_t n = ks ? strlen(ks) : 0;
    if (n == 0 && ZH.srv && ZH.srv->secret_len > 0) { uint32_t me = ZH.srv->local_ip; node_key(me, key); goto have_key; }      /* no key typed: this node's relay key comes from the cluster secret and its address */
    if (n != 64) { fprintf(stderr, "[ZH] onion: ZH_ONION is on but ZH_ONION_KEY is not 64 hex characters (zchg_daemon --onion-key makes one); relay not started\n"); return -1; }
    for (int i = 0; i < 32; i++) {
        int h = hexval(ks[2 * i]), l = hexval(ks[2 * i + 1]); if (h < 0 || l < 0) { fprintf(stderr, "[ZH] onion: ZH_ONION_KEY is not hex; relay not started\n"); return -1; } key[i] = (uint8_t)(h * 16 + l); }
have_key:;
    uint32_t bind_ip = ZH.srv && ZH.srv->local_ip ? ZH.srv->local_ip : 0;
    if (!zh_onion_relay_start(bind_ip, (uint16_t)port, key, bind_ip)) { fprintf(stderr, "[ZH] onion: cannot listen on port %d\n", port); return -1; }
    fprintf(stderr, "[ZH] onion: relay on port %d (layers of the keyed mix; not the Tor network)\n", port);
    return 0;
}
int zh_onion_print_key(void) {
    uint8_t b[32]; FILE *f = fopen("/dev/urandom", "rb"); if (!f || fread(b, 1, 32, f) != 32) { if (f) fclose(f); return 1; } fclose(f);
    for (int i = 0; i < 32; i++) printf("%02x", b[i]); printf("\n"); return 0;
}
