/*
 * zh_onion.c - a lightweight onion engine over the mesh, C only (libc + the tree's own keyed mix, aether/ae4). No OpenSSL, no Tor network, no third party.
 *
 * A client picks relays from its own list (ip, port, that relay's secret) and builds one setup blob, innermost first. Each layer is
 *   nonce(16) | ctlen(2, big endian) | ct | tag(8)
 * where ct is the layer's plaintext XOR a keystream from ae4_mix(relay secret, nonce) and tag is a keyed tag over ct. The plaintext is
 *   type(1: 1 = pass on, 2 = exit) | ip(4) | port(2) | inner_len(2) | inner
 * A relay checks the tag (a wrong secret or a changed byte drops the connection), reads where to go next, dials it and sends the inner blob on.
 * The last relay dials the destination and answers a status byte. After that every relay strips one keystream layer going out and adds one coming
 * back (the key is the one derived from that layer's nonce), so the stream between hops looks like noise and differs at every hop.
 *
 * What a relay learns: its neighbours, and its own layer. The exit sees the destination and plaintext data (as any exit does); the first hop sees the
 * client's address. What this is not: there is no public-key exchange here, so a relay's secret must reach the client by a channel you trust, and a
 * relay that is later captured can decrypt what was recorded for it (no forward secrecy). There is no end-to-end integrity inside the stream (a
 * hop can flip bits; the setup is authenticated, the data is not), no padding or cover traffic, and ae4_mix has not been analysed as a cipher or MAC.
 * Timing and volume stay visible to anyone watching a link.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "../include/zh_onion.h"
#include "../aether/ae4.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifdef ONION_DEBUG
#define DBG(...) fprintf(stderr, "[onion] " __VA_ARGS__), fputc(10, stderr)
#else
#define DBG(...) ((void)0)
#endif
#define CHUNK 1024
#define MAXCONN 256
#define MAXBLOB 65000
static atomic_int g_conns;

typedef struct { uint8_t key[16]; char dir; uint64_t pos, cchunk; int have; uint8_t ks[CHUNK]; } ks_t;
static void ks_init(ks_t *k, const uint8_t key[16], char dir) { memset(k, 0, sizeof *k); memcpy(k->key, key, 16); k->dir = dir; }
static void ks_apply(ks_t *k, uint8_t *b, size_t n) {
    while (n) {
        uint64_t chunk = k->pos / CHUNK; size_t off = (size_t)(k->pos % CHUNK), take = CHUNK - off; if (take > n) take = n;
        if (!k->have || k->cchunk != chunk) { uint8_t t[32 + CHUNK]; ae4_mix(k->key, 16, &k->dir, 1, &chunk, 8, t, sizeof t); memcpy(k->ks, t + 32, CHUNK); k->cchunk = chunk; k->have = 1; }   /* bytes 32.. (aether/pipe_auth.h) */
        for (size_t i = 0; i < take; i++) b[i] ^= k->ks[off + i];
        k->pos += take; b += take; n -= take;
    }
}
static void layer_key(const uint8_t secret[32], const uint8_t nonce[16], uint8_t k[16]) { uint8_t t[64]; ae4_mix(secret, 32, "zh-onion", 8, nonce, 16, t, 64); memcpy(k, t + 32, 16); }
static void layer_tag(const uint8_t k[16], const uint8_t *ct, size_t n, uint8_t tag[8]) { uint8_t t[40]; ae4_mix(k, 16, "zh-onion-tag", 12, ct, n, t, 40); memcpy(tag, t + 32, 8); }
static int tag_eq(const uint8_t *a, const uint8_t *b) { uint8_t d = 0; for (int i = 0; i < 8; i++) d |= a[i] ^ b[i]; return d == 0; }
static int rnd(uint8_t *p, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); if (!f) return 0; size_t r = fread(p, 1, n, f); fclose(f); return r == n; }
static int wr(int fd, const uint8_t *b, size_t n) { while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL); if (w < 0) { if (errno == EINTR) continue; return -1; } if (w == 0) return -1; b += w; n -= (size_t)w; } return 0; }
static int rd(int fd, uint8_t *b, size_t n) { while (n) { ssize_t r = recv(fd, b, n, 0); if (r < 0) { if (errno == EINTR) continue; return -1; } if (r == 0) return -1; b += r; n -= (size_t)r; } return 0; }

/* one layer: plaintext in, blob out (returns its length), and the layer's data key */
static size_t make_layer(const uint8_t secret[32], const uint8_t *pt, size_t ptn, uint8_t *out, uint8_t kdata[16]) {
    uint8_t nonce[16]; if (!rnd(nonce, 16)) return 0;
    layer_key(secret, nonce, kdata);
    memcpy(out, nonce, 16); out[16] = (uint8_t)(ptn >> 8); out[17] = (uint8_t)ptn;
    memcpy(out + 18, pt, ptn);
    ks_t k; ks_init(&k, kdata, 'S'); ks_apply(&k, out + 18, ptn);
    layer_tag(kdata, out + 18, ptn, out + 18 + ptn);
    return 18 + ptn + 8;
}

typedef struct { atomic_int alive; int a, b; } pair_t;
typedef struct { int from, to; ks_t k[ZH_ONION_MAXHOPS]; int nk; pair_t *pr; } pump_t;
static void *pump_main(void *arg) {
    pump_t *p = arg; uint8_t buf[8192];
    for (;;) {
        ssize_t r = recv(p->from, buf, sizeof buf, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        for (int i = 0; i < p->nk; i++) ks_apply(&p->k[i], buf, (size_t)r);
        if (wr(p->to, buf, (size_t)r) != 0) break;
    }
    shutdown(p->pr->a, SHUT_RDWR); shutdown(p->pr->b, SHUT_RDWR);
    if (atomic_fetch_sub(&p->pr->alive, 1) == 1) { close(p->pr->a); close(p->pr->b); free(p->pr); atomic_fetch_sub(&g_conns, 1); }
    free(p); return NULL;
}
/* a: the side towards the client (or the caller), b: the side towards the destination (or the net). fwd moves a->b, back moves b->a. */
static int start_pumps(int a, int b, ks_t *fk, ks_t *bk, int nk) {
    pair_t *pr = malloc(sizeof *pr); pump_t *f = calloc(1, sizeof *f), *k = calloc(1, sizeof *k);
    if (!pr || !f || !k) { free(pr); free(f); free(k); return -1; }
    atomic_init(&pr->alive, 2); pr->a = a; pr->b = b;
    f->from = a; f->to = b; f->pr = pr; f->nk = nk; memcpy(f->k, fk, sizeof(ks_t) * (size_t)nk);
    k->from = b; k->to = a; k->pr = pr; k->nk = nk; memcpy(k->k, bk, sizeof(ks_t) * (size_t)nk);
    pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 * 1024);
    pthread_t t;
    if (pthread_create(&t, &at, pump_main, f) != 0) { free(pr); free(f); free(k); return -1; }
    if (pthread_create(&t, &at, pump_main, k) != 0) { shutdown(a, SHUT_RDWR); shutdown(b, SHUT_RDWR); free(k); atomic_fetch_sub(&pr->alive, 1); return 0; }
    return 0;
}
static int dial(uint32_t ip, uint16_t port, uint32_t src, int secs) {
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return -1;
    struct timeval to = { secs, 0 }; setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to); setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
    int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (src) { struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr.s_addr = src }; (void)bind(fd, (struct sockaddr *)&s, sizeof s); }
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = ip };
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    return fd;
}
static void blocking(int fd) { struct timeval n = { 0, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &n, sizeof n); setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &n, sizeof n); }

struct zh_onion_relay { int lfd; uint8_t key[32]; uint32_t src; _Atomic uint32_t last_peer; };
typedef struct { zh_onion_relay_t *r; int fd; } job_t;
static void *relay_conn(void *arg) {
    job_t *j = arg; zh_onion_relay_t *R = j->r; int net = j->fd; free(j);
    struct timeval to = { 8, 0 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to); setsockopt(net, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to);
    int one = 1; setsockopt(net, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    uint8_t hdr[18]; uint8_t *ct = NULL; DBG("relay: connection");
    if (rd(net, hdr, 18) != 0) goto drop;
    size_t ctn = ((size_t)hdr[16] << 8) | hdr[17]; if (ctn < 9 || ctn > MAXBLOB) goto drop;
    ct = malloc(ctn + 8); if (!ct) goto drop;
    if (rd(net, ct, ctn + 8) != 0) goto drop;
    uint8_t kd[16], tg[8]; layer_key(R->key, hdr, kd); layer_tag(kd, ct, ctn, tg);
    if (!tag_eq(tg, ct + ctn)) { DBG("tag mismatch"); goto drop; }                                   /* wrong secret, or a changed byte */
    { ks_t sk; ks_init(&sk, kd, 'S'); ks_apply(&sk, ct, ctn); }
    DBG("relay: layer ok");
    uint8_t type = ct[0]; uint32_t ip; uint16_t port, innern; memcpy(&ip, ct + 1, 4); port = (uint16_t)((ct[5] << 8) | ct[6]); innern = (uint16_t)((ct[7] << 8) | ct[8]);
    if ((size_t)innern + 9 != ctn) goto drop;
    int next = dial(ip, port, R->src, 5); if (next < 0) { DBG("next hop unreachable errno %d", errno); goto drop; }
    ks_t fk, bk; ks_init(&fk, kd, 'f'); ks_init(&bk, kd, 'b');
    if (type == 1) { if (innern < 35 || wr(next, ct + 9, innern) != 0) { close(next); goto drop; } }
    else if (type == 2) { uint8_t st = 0; ks_apply(&bk, &st, 1); if (wr(net, &st, 1) != 0) { close(next); goto drop; } }   /* connected: the status byte goes back with this layer on it */
    else { close(next); goto drop; }
    DBG("relay: dialled next, type %d", type);
    blocking(net); blocking(next);
    free(ct); ct = NULL;
    if (start_pumps(net, next, &fk, &bk, 1) != 0) { close(net); close(next); atomic_fetch_sub(&g_conns, 1); }
    return NULL;
drop:
    DBG("relay dropped a connection (errno %d)", errno);
    free(ct); close(net); atomic_fetch_sub(&g_conns, 1); return NULL;
}
static void *accept_main(void *arg) {
    zh_onion_relay_t *R = arg;
    for (;;) {
        struct sockaddr_in pa; socklen_t pl = sizeof pa;
        int c = accept(R->lfd, (struct sockaddr *)&pa, &pl); if (c < 0) { if (errno == EINTR) continue; usleep(50000); continue; }
        DBG("accepted, conns %d", atomic_load(&g_conns));
        if (atomic_load(&g_conns) >= MAXCONN) { close(c); continue; }
        atomic_store(&R->last_peer, pa.sin_addr.s_addr);
        job_t *j = malloc(sizeof *j); if (!j) { close(c); continue; }
        j->r = R; j->fd = c; atomic_fetch_add(&g_conns, 1);
        pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 * 1024);
        pthread_t t; int prc = pthread_create(&t, &at, relay_conn, j); if (prc != 0) { DBG("thread create failed %d", prc); close(c); free(j); atomic_fetch_sub(&g_conns, 1); }
    }
    return NULL;
}
zh_onion_relay_t *zh_onion_relay_start(uint32_t bind_ip, uint16_t port, const uint8_t key[32], uint32_t src_ip) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0); if (lfd < 0) return NULL;
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = bind_ip };
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 64) != 0) { close(lfd); return NULL; }
    zh_onion_relay_t *R = calloc(1, sizeof *R); if (!R) { close(lfd); return NULL; }
    R->lfd = lfd; memcpy(R->key, key, 32); R->src = src_ip;
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, accept_main, R) != 0) { close(lfd); free(R); return NULL; }
    return R;
}
uint32_t zh_onion_relay_last_peer(const zh_onion_relay_t *r) { return r ? atomic_load(&((zh_onion_relay_t *)r)->last_peer) : 0; }

static int onion_open(const zh_onion_hop_t *hops, int n, uint32_t dest_ip, uint16_t dest_port, uint32_t src_ip, uint8_t (*blob)[MAXBLOB + 64]);
int zh_onion_open(const zh_onion_hop_t *hops, int n, uint32_t dest_ip, uint16_t dest_port, uint32_t src_ip) {
    uint8_t (*blob)[MAXBLOB + 64] = malloc(2 * (MAXBLOB + 64)); if (!blob) return -1;
    int fd = onion_open(hops, n, dest_ip, dest_port, src_ip, blob); free(blob); return fd;
}
static int onion_open(const zh_onion_hop_t *hops, int n, uint32_t dest_ip, uint16_t dest_port, uint32_t src_ip, uint8_t (*blob)[MAXBLOB + 64]) {
    if (n < 1 || n > ZH_ONION_MAXHOPS) return -1;
    int cur = 0;                                                             /* the layer being built and the one inside it (heap: see above) */
    uint8_t kd[ZH_ONION_MAXHOPS][16]; size_t inner_n = 0;
    for (int i = n - 1; i >= 0; i--) {
        uint8_t pt[MAXBLOB]; size_t ptn;
        if (i == n - 1) { pt[0] = 2; memcpy(pt + 1, &dest_ip, 4); pt[5] = (uint8_t)(dest_port >> 8); pt[6] = (uint8_t)dest_port; pt[7] = pt[8] = 0; ptn = 9; }
        else { pt[0] = 1; memcpy(pt + 1, &hops[i + 1].ip, 4); pt[5] = (uint8_t)(hops[i + 1].port >> 8); pt[6] = (uint8_t)hops[i + 1].port; pt[7] = (uint8_t)(inner_n >> 8); pt[8] = (uint8_t)inner_n; memcpy(pt + 9, blob[cur ^ 1], inner_n); ptn = 9 + inner_n; }
        if (ptn > MAXBLOB - 30) return -1;
        size_t bn = make_layer(hops[i].key, pt, ptn, blob[cur], kd[i]); if (!bn) return -1;
        inner_n = bn; cur ^= 1;
    }
    const uint8_t *first = blob[cur ^ 1];
    int net = dial(hops[0].ip, hops[0].port, src_ip, 5); if (net < 0) { DBG("first hop unreachable errno %d", errno); return -1; }
    if (wr(net, first, inner_n) != 0) { close(net); return -1; }
    ks_t fk[ZH_ONION_MAXHOPS], bk[ZH_ONION_MAXHOPS];
    for (int i = 0; i < n; i++) { ks_init(&fk[i], kd[i], 'f'); ks_init(&bk[i], kd[i], 'b'); }
    uint8_t st; struct timeval to = { 10, 0 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
    if (rd(net, &st, 1) != 0) { DBG("no status byte errno %d", errno); close(net); return -1; }                    /* the exit's status byte, with one layer per hop on it */
    for (int i = 0; i < n; i++) ks_apply(&bk[i], &st, 1);
    if (st != 0) { close(net); return -1; }
    blocking(net);
    int sp[2]; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) { close(net); return -1; }
    atomic_fetch_add(&g_conns, 1);
    /* the caller's side is sp[1]; the net side is on the "b" end. forward: caller -> net adds every layer (the relays strip them); back strips them. */
    if (start_pumps(sp[0], net, fk, bk, n) != 0) { close(net); close(sp[0]); close(sp[1]); atomic_fetch_sub(&g_conns, 1); return -1; }
    return sp[1];
}
