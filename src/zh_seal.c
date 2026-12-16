/*
 * zh_seal.c - the link between two nodes is a stream nobody can read: no HTTP request line, no header, no frame, only noise after a hello.
 *
 * With ZH_SEAL=1 (and ZH_SEAL_PORT) every connection one node makes to another (cluster frames, the tunnel's lanes, polls) is dialled to the peer's seal port instead of its
 * HTTP port. Both ends send a 16-byte random hello; the session key is the tree's keyed mix of the cluster secret and the two hellos, so a recorded session is no use in another.
 * From then on every byte in each direction is XORed with a keystream from the same mix (one block of 1024 bytes per call, bytes 32.. of its output: aether/pipe_auth.h
 * measured that the first 32 do not diffuse). The daemon's own HTTP code runs unchanged on the inside of a local socket pair (dialling) or on a local connection to its own
 * HTTP port (listening); the frames carry their own signatures, so what rides inside is still authenticated by the cluster secret. Nothing here is OpenSSL or TLS.
 *
 * What it does not do: it is not shown to be a cipher (see aether/pipe_auth.h on ae4_mix); the address of the peer, and the size and timing of what flows, are still seen.
 * A connection that cannot make the hello is dropped. Without a seal port a node does nothing here.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "zchg_hole.h"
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

#define SEAL_CHUNK 1024
#define SEAL_MAXCONN 256
static int g_port = -1, g_debug;
static atomic_int g_conns;

typedef struct { uint8_t key[16]; char dir; uint64_t pos, cchunk; int have; uint8_t ks[SEAL_CHUNK]; } ks_t;
static void ks_apply(ks_t *k, uint8_t *b, size_t n) {
    while (n) {
        uint64_t chunk = k->pos / SEAL_CHUNK; size_t off = (size_t)(k->pos % SEAL_CHUNK), take = SEAL_CHUNK - off; if (take > n) take = n;
        if (!k->have || k->cchunk != chunk) {
            uint8_t t[32 + SEAL_CHUNK]; ae4_mix(k->key, 16, &k->dir, 1, &chunk, 8, t, sizeof t); memcpy(k->ks, t + 32, SEAL_CHUNK); k->cchunk = chunk; k->have = 1;   /* bytes 32.. */
        }
        for (size_t i = 0; i < take; i++) b[i] ^= k->ks[off + i];
        k->pos += take; b += take; n -= take;
    }
}
int zh_seal_enabled(void) {
    if (g_port < 0) {
        const char *s = getenv("ZH_SEAL"), *p = getenv("ZH_SEAL_PORT"), *d = getenv("ZH_TUNNEL_DEBUG");
        g_debug = d && atoi(d) != 0;
        g_port = (s && atoi(s) != 0 && p && atoi(p) > 0 && atoi(p) < 65536) ? atoi(p) : 0;
    }
    return g_port > 0 && ZH.srv != NULL;
}
static int random_bytes(uint8_t *p, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); if (!f) return 0; size_t r = fread(p, 1, n, f); fclose(f); return r == n; }
static int write_all(int fd, const uint8_t *b, size_t n) {
    while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL); if (w < 0) { if (errno == EINTR) continue; return -1; } if (w == 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}
static int read_exact(int fd, uint8_t *b, size_t n) {
    while (n) { ssize_t r = recv(fd, b, n, 0); if (r < 0) { if (errno == EINTR) continue; return -1; } if (r == 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}
static void session_key(const uint8_t hc[16], const uint8_t hs[16], uint8_t key[16]) {
    uint8_t both[32], t[64]; memcpy(both, hc, 16); memcpy(both + 16, hs, 16);
    ae4_mix(ZH.srv->cluster_secret, ZH.srv->secret_len, "zh-seal", 7, both, sizeof both, t, 64); memcpy(key, t + 32, 16);
}

typedef struct { int from, to; ks_t in, out; int mode_in_decrypt; atomic_int *alive; int fd_a, fd_b; } half_t;
typedef struct { atomic_int alive; int a, b; } pair_t;
typedef struct { int from, to; ks_t k; pair_t *pr; } pump_t;
static void *pump_main(void *arg) {                    /* one direction: read, XOR, write; when it ends the other direction is cut and the last one closes */
    pump_t *p = arg; uint8_t buf[8192];
    for (;;) {
        ssize_t r = recv(p->from, buf, sizeof buf, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        ks_apply(&p->k, buf, (size_t)r);
        if (write_all(p->to, buf, (size_t)r) != 0) break;
    }
    shutdown(p->pr->a, SHUT_RDWR); shutdown(p->pr->b, SHUT_RDWR);
    if (atomic_fetch_sub(&p->pr->alive, 1) == 1) { close(p->pr->a); close(p->pr->b); free(p->pr); atomic_fetch_sub(&g_conns, 1); }
    free(p); return NULL;
}
static int start_relay(int net, int loc, const uint8_t key[16], int is_client) {
    pair_t *pr = malloc(sizeof *pr); pump_t *up = malloc(sizeof *up), *dn = malloc(sizeof *dn);
    if (!pr || !up || !dn) { free(pr); free(up); free(dn); return -1; }
    atomic_init(&pr->alive, 2); pr->a = net; pr->b = loc;
    char out_dir = is_client ? 'c' : 's', in_dir = is_client ? 's' : 'c';
    up->from = loc; up->to = net; up->pr = pr; memset(&up->k, 0, sizeof up->k); memcpy(up->k.key, key, 16); up->k.dir = out_dir;      /* inside -> wire: encrypt */
    dn->from = net; dn->to = loc; dn->pr = pr; memset(&dn->k, 0, sizeof dn->k); memcpy(dn->k.key, key, 16); dn->k.dir = in_dir;      /* wire -> inside: decrypt */
    pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 96 * 1024);
    pthread_t t;
    if (pthread_create(&t, &at, pump_main, up) != 0) { free(pr); free(up); free(dn); return -1; }
    if (pthread_create(&t, &at, pump_main, dn) != 0) { shutdown(net, SHUT_RDWR); shutdown(loc, SHUT_RDWR); free(dn); atomic_fetch_sub(&pr->alive, 1); return 0; }   /* the first pump frees the pair on its way out */
    return 0;
}

int zh_seal_dial(uint32_t peer_ip, uint32_t local_ip) {
    struct sockaddr_storage a; socklen_t al;
    if (zh_key_sockaddr(peer_ip, (uint16_t)g_port, &a, &al) != 0) return -1;
    int net = socket(a.ss_family, SOCK_STREAM, 0); if (net < 0) return -1;
    struct timeval to = { 1, 500000 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to); setsockopt(net, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to);
    int one = 1; setsockopt(net, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (local_ip) { struct sockaddr_storage src; socklen_t sl; if (zh_key_sockaddr(local_ip, 0, &src, &sl) == 0 && src.ss_family == a.ss_family) (void)bind(net, (struct sockaddr *)&src, sl); }
    if (connect(net, (struct sockaddr *)&a, al) != 0) { close(net); return -1; }
    uint8_t hc[16], hs[16];
    if (!random_bytes(hc, 16) || write_all(net, hc, 16) != 0 || read_exact(net, hs, 16) != 0) { close(net); return -1; }
    uint8_t key[16]; session_key(hc, hs, key);
    struct timeval none = { 0, 0 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none); setsockopt(net, SOL_SOCKET, SO_SNDTIMEO, &none, sizeof none);   /* the pumps block */
    int sp[2]; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) { close(net); return -1; }
    if (atomic_load(&g_conns) >= SEAL_MAXCONN || start_relay(net, sp[0], key, 1) != 0) { close(net); close(sp[0]); close(sp[1]); return -1; }
    atomic_fetch_add(&g_conns, 1);
    setsockopt(sp[1], SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to); setsockopt(sp[1], SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to);      /* the caller's bounds, as on a plain connect */
    return sp[1];
}

static void *accept_main(void *arg) {
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        int net = accept(lfd, NULL, NULL); if (net < 0) { if (errno == EINTR) continue; usleep(100000); continue; }
        struct timeval to = { 5, 0 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to); setsockopt(net, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to);
        int one = 1; setsockopt(net, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        uint8_t hc[16], hs[16];
        if (atomic_load(&g_conns) >= SEAL_MAXCONN || read_exact(net, hc, 16) != 0 || !random_bytes(hs, 16) || write_all(net, hs, 16) != 0) { close(net); continue; }
        uint8_t key[16]; session_key(hc, hs, key);
        struct sockaddr_storage a; socklen_t al;
        if (zh_key_sockaddr(ZH.srv->local_ip ? ZH.srv->local_ip : htonl(INADDR_LOOPBACK), ZH.srv->port, &a, &al) != 0) { close(net); continue; }
        int loc = socket(a.ss_family, SOCK_STREAM, 0);
        if (loc >= 0 && ZH.srv->local_ip) { struct sockaddr_storage src; socklen_t sl; if (zh_key_sockaddr(ZH.srv->local_ip, 0, &src, &sl) == 0 && src.ss_family == a.ss_family) (void)bind(loc, (struct sockaddr *)&src, sl); }   /* the relay hop starts from the node's own address */
        if (loc >= 0) { struct timeval ct = { 3, 0 }; setsockopt(loc, SOL_SOCKET, SO_SNDTIMEO, &ct, sizeof ct); }   /* a blocked local hop must not stall the accept loop */
        if (loc < 0 || connect(loc, (struct sockaddr *)&a, al) != 0) { if (loc >= 0) close(loc); close(net); continue; }
        struct timeval none = { 0, 0 }; setsockopt(net, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none); setsockopt(net, SOL_SOCKET, SO_SNDTIMEO, &none, sizeof none); setsockopt(loc, SOL_SOCKET, SO_SNDTIMEO, &none, sizeof none);
        setsockopt(loc, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (start_relay(net, loc, key, 0) != 0) { close(net); close(loc); continue; }
        atomic_fetch_add(&g_conns, 1);
    }
    return NULL;
}
int zh_seal_start(void) {
    if (!zh_seal_enabled()) return 0;
    struct sockaddr_storage a; socklen_t al;
    if (zh_key_sockaddr(ZH.srv->local_ip ? ZH.srv->local_ip : htonl(INADDR_ANY), (uint16_t)g_port, &a, &al) != 0) return -1;
    int lfd = socket(a.ss_family, SOCK_STREAM, 0); if (lfd < 0) return -1;
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(lfd, (struct sockaddr *)&a, al) != 0 || listen(lfd, 64) != 0) { fprintf(stderr, "[ZH] seal: cannot listen on port %d: %s\n", g_port, strerror(errno)); close(lfd); return -1; }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, accept_main, (void *)(intptr_t)lfd) != 0) { close(lfd); return -1; }
    fprintf(stderr, "[ZH] seal: links between nodes are sealed (port %d); no HTTP is sent between nodes\n", g_port);
    return 0;
}
