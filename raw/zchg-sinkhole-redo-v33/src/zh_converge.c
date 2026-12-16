/*
 * zh_converge.c - peers are admitted by a state they converge on, not by an address.
 *
 * Ported from HDGL-fabric (hdgl_genome_fabric.c, hdgl_peer_discovery.hdgl), where nodes carry no names: each gossips a 32-bit digest (dn_aggregate), folds
 * the peer's into its own by an exponential average (alpha 0.3), and when the two are within Hamming distance 4 of each other that is GENOME-LOCK.
 *
 * Here, with ZH_CONVERGE=1:
 *   - every node starts from a digest it makes on boot with the tree's keyed mix (secret + a boot nonce): different on each node, never written anywhere;
 *   - it sends the digest in a LOCK frame (signed with the cluster secret like every frame) to each peer, and folds each peer's digest into its own
 *     (the integer form of 0.3*peer + 0.7*self, snapping to the peer when they are within 3);
 *   - a peer is LOCKED once three digests in a row are within Hamming 3 of ours, and stays so while they keep arriving; a locked peer's frames are admitted from whatever address they arrive from
 *     (the address the daemon compares a frame's source to, and the ZH_TUNNEL_NAT_PEERS list, stop being required), and a peer that polls us is
 *     remembered as one that cannot be dialled: the return path is the lane it came in on.
 * ZH_CONCEAL=1 (cover): the digest frame goes out every ZH_CONCEAL_MS (250) at one size (ZH_CONCEAL_BYTES, 1024), the rest of it keyed noise made with the same mix,
 * so to someone watching the wire the link is never quiet and its small frames are all alike. It is a floor, not a ceiling: bursts above it are still seen,
 * and the direction from a node that cannot be dialled back to a node behind NAT is answered on that node's polls, so it is not covered.
 * The LOCK frame itself is exempt from the address check (it is how a locked state comes about, and it only moves digests).
 * Peers still start from addresses (ZH_PEERS) as places to knock, as the fabric's sector list does; they are not what makes a peer trusted.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zchg_transport.h"
#include "../aether/ae4.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#define CV_MAX 16
#define CV_HAMMING 4
#define CV_TTL_MS 15000
#define CV_NEED 3          /* digests heard, each within the distance, before a peer counts as locked: one frame does not move a peer in */
typedef struct { uint32_t ip, dn; int locked, agree; uint64_t seen_ms; } cv_peer_t;
static int       g_on = -1, g_debug;
static uint32_t  g_dn;
static cv_peer_t g_p[CV_MAX]; static int g_np;
static uint64_t  g_last_ms;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;   /* the digest and the table: the main loop folds, the sender thread reads */
static int       g_thread;
static int       g_conceal, g_conceal_ms = 250, g_conceal_bytes = 1024;      /* ZH_CONCEAL: cover frames at a steady pace, all one size */
static uint64_t  g_cover_ctr; static long g_cover_sent;

int zh_converge_enabled(void) {
    if (g_on < 0) {
        const char *e = getenv("ZH_CONVERGE"); g_on = e && atoi(e) != 0;
        const char *d = getenv("ZH_TUNNEL_DEBUG"); g_debug = d && atoi(d) != 0;
        const char *c = getenv("ZH_CONCEAL"); g_conceal = c && atoi(c) != 0;
        const char *cm = getenv("ZH_CONCEAL_MS"); if (cm && atoi(cm) >= 20) g_conceal_ms = atoi(cm);
        const char *cb = getenv("ZH_CONCEAL_BYTES"); if (cb && atoi(cb) >= 64 && atoi(cb) <= 60000) g_conceal_bytes = atoi(cb);
    }
    return g_on && ZH.srv != NULL;
}
static uint64_t now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
static int hamming(uint32_t a, uint32_t b) { return __builtin_popcount(a ^ b); }
static void own_digest(void) {
    if (g_dn) return;
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    uint8_t nonce[16]; uint64_t n0 = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20), n1 = (uint64_t)getpid() * 0x9E3779B97F4A7C15ULL;
    memcpy(nonce, &n0, 8); memcpy(nonce + 8, &n1, 8);
    uint8_t t[64]; ae4_mix(ZH.srv->cluster_secret, ZH.srv->secret_len, "zh-dn", 5, nonce, sizeof nonce, t, 64);   /* bytes 32.. diffuse (aether/pipe_auth.h) */
    memcpy(&g_dn, t + 32, 4); if (!g_dn) g_dn = 1;
}
static cv_peer_t *peer_of(uint32_t ip, int create) {
    for (int i = 0; i < g_np; i++) if (g_p[i].ip == ip) return &g_p[i];
    if (!create || g_np >= CV_MAX) return NULL;
    g_p[g_np] = (cv_peer_t){ .ip = ip }; return &g_p[g_np++];
}
static uint32_t fold(uint32_t self, uint32_t peer) {                        /* 0.3 * peer + 0.7 * self, to a whole number; exact once they are within 3 */
    int64_t d = (int64_t)peer - (int64_t)self; int64_t step = d * 3 / 10;
    if (step == 0 && d != 0) step = d > 0 ? 1 : -1;
    return (uint32_t)((int64_t)self + step);
}
static const char *ipstr(uint32_t ip, char *b) { struct in_addr a = { ip }; inet_ntop(AF_INET, &a, b, INET_ADDRSTRLEN); return b; }

int zh_converge_admits(uint32_t ip) {
    if (!zh_converge_enabled()) return 0;
    pthread_mutex_lock(&g_mu);
    cv_peer_t *p = peer_of(ip, 0);
    int ok = p && p->locked && now_ms() - p->seen_ms < CV_TTL_MS;
    pthread_mutex_unlock(&g_mu);
    return ok;
}
void zh_converge_handle_frame(const zchg_frame_t *frame) {
    if (!zh_converge_enabled() || !frame || !frame->payload || frame->payload_len < 4) return;
    { static int said; if (g_debug && said < 3) { said++; char b[INET_ADDRSTRLEN]; fprintf(stderr, "[ZH] converge: a digest arrived from %s (%u bytes)\n", ipstr(frame->header.source_ip, b), (unsigned)frame->payload_len); } }
    uint32_t peer_dn; memcpy(&peer_dn, frame->payload, 4);
    pthread_mutex_lock(&g_mu);
    own_digest();
    cv_peer_t *p = peer_of(frame->header.source_ip, 1);
    if (!p) { pthread_mutex_unlock(&g_mu); return; }
    p->dn = peer_dn; p->seen_ms = now_ms();
    g_dn = fold(g_dn, peer_dn);
    int h = hamming(g_dn, peer_dn);
    p->agree = h < CV_HAMMING ? (p->agree < CV_NEED ? p->agree + 1 : p->agree) : 0;     /* a miss starts the count again */
    int lock = p->agree >= CV_NEED;
    if (lock != p->locked && g_debug) { char b[INET_ADDRSTRLEN]; fprintf(stderr, "[ZH] converge: %s with %s (hamming %d, digest %08x)\n", lock ? "LOCKED" : "lock lost", ipstr(p->ip, b), h, g_dn); }
    p->locked = lock;
    pthread_mutex_unlock(&g_mu);
}
static void send_to(uint32_t ip, uint32_t dn, int via_outbox) {
    zchg_frame_t f; memset(&f, 0, sizeof f);
    f.header.version = zchg_FRAME_VERSION; f.header.type = zchg_FRAME_LOCK; f.header.source_ip = ZH.srv->local_ip;
    size_t plen = g_conceal ? (size_t)g_conceal_bytes : 4;                           /* with cover on, every digest frame is the same size, and the rest is keyed noise */
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL; f.header.payload_len = (uint32_t)plen; f.payload_len = plen;
    f.payload = malloc(plen); if (!f.payload) return; memcpy(f.payload, &dn, 4);
    if (g_conceal) {
        for (size_t off = 4; off < plen; off += 32) {
            uint8_t t[64]; uint64_t c = ++g_cover_ctr; ae4_mix(ZH.srv->cluster_secret, ZH.srv->secret_len, "zh-cover", 8, &c, 8, t, 64);
            size_t n = plen - off < 32 ? plen - off : 32; memcpy(f.payload + off, t + 32, n);       /* bytes 32.. diffuse (aether/pipe_auth.h) */
        }
    }
    if (via_outbox) { (void)zh_tunnel_outbox_put(ip, &f); free(f.payload); return; }       /* cannot be dialled: it takes it from its poll reply */
    zchg_frame_t *resp = NULL;
    int st = 0; errno = 0;
    int rc = zchg_client_send_frame(ZH.srv, ip, 0, &f, &resp, &st);
    { static int said; if (g_debug && said < 3) { said++; char b[INET_ADDRSTRLEN]; fprintf(stderr, "[ZH] converge: sent a digest to %s (rc %d, http %d, errno %d)\n", ipstr(ip, b), rc, st, errno); } }
    if (resp) { if (resp->payload) free(resp->payload); free(resp); }
    free(f.payload);
}
static void *sender_main(void *arg) {                                  /* dials the peers: off the main loop, or two nodes sending to each other at once wait on each other's reply */
    (void)arg;
    for (;;) {
        usleep((unsigned)(g_conceal ? g_conceal_ms : 500) * 1000);
        uint32_t ips[CV_MAX + 16], dn; int n = 0;
        pthread_mutex_lock(&g_mu);
        dn = g_dn;
        for (int i = 0; i < ZH.peer_count && n < CV_MAX; i++) if (ZH.peers[i] && ZH.peers[i] != ZH.srv->local_ip) ips[n++] = ZH.peers[i];
        for (int i = 0; i < g_np && n < CV_MAX + 15; i++) {
            int known = 0; for (int j = 0; j < n; j++) if (ips[j] == g_p[i].ip) known = 1;
            if (!known && now_ms() - g_p[i].seen_ms < CV_TTL_MS) ips[n++] = g_p[i].ip;   /* a peer that knocked on us and is not in our list: answer it too */
        }
        pthread_mutex_unlock(&g_mu);
        for (int i = 0; i < n; i++) if (!zh_tunnel_nat_peer(ips[i])) {
            send_to(ips[i], dn, 0);
            if (g_conceal && ++g_cover_sent % 40 == 0 && g_debug) fprintf(stderr, "[ZH] converge: cover traffic running (%ld frames of %d bytes so far)\n", g_cover_sent, g_conceal_bytes);
        }
    }
    return NULL;
}
void zh_converge_tick(uint64_t unused_ms) {
    (void)unused_ms;
    if (!zh_converge_enabled()) return;
    uint64_t now = now_ms(); if (now - g_last_ms < 500) return; g_last_ms = now;
    pthread_mutex_lock(&g_mu); own_digest(); uint32_t dn = g_dn; pthread_mutex_unlock(&g_mu);
    if (!g_thread) {
        g_thread = 1; pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &a, sender_main, NULL) != 0) g_thread = 0;
        if (g_debug) fprintf(stderr, "[ZH] converge: on, own digest %08x, %d peer(s) to knock on\n", dn, ZH.peer_count);
    }
    for (int i = 0; i < ZH.peer_count; i++) if (ZH.peers[i] && zh_tunnel_nat_peer(ZH.peers[i])) send_to(ZH.peers[i], dn, 1);     /* the outbox is the main loop's */
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_np; i++) {
        if (zh_tunnel_nat_peer(g_p[i].ip) && now - g_p[i].seen_ms < CV_TTL_MS) { int known = 0; for (int j = 0; j < ZH.peer_count; j++) if (ZH.peers[j] == g_p[i].ip) known = 1; if (!known) send_to(g_p[i].ip, dn, 1); }
        if (g_p[i].locked && now - g_p[i].seen_ms >= CV_TTL_MS) {
            g_p[i].locked = 0; if (g_debug) { char b[INET_ADDRSTRLEN]; fprintf(stderr, "[ZH] converge: lock lost with %s (silent)\n", ipstr(g_p[i].ip, b)); }
        }
    }
    pthread_mutex_unlock(&g_mu);
}
