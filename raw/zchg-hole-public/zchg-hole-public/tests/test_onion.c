/* test_onion.c - the onion engine on loopback: three relays, a destination, a tap on the first hop. Build: see `make test_onion`. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "../include/zh_onion.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int fails;
#define CHECK(name, ok) do { int _o = (ok); printf("%s %s\n", _o ? "PASS" : "FAIL", name); if (!_o) fails++; } while (0)
static uint32_t IP(const char *s) { return inet_addr(s); }
static atomic_uint dest_peer; static atomic_int dest_conns;

static void *echo_conn(void *a) { int fd = (int)(intptr_t)a; uint8_t b[4096]; ssize_t r; while ((r = recv(fd, b, sizeof b, 0)) > 0) { size_t o = 0; while (o < (size_t)r) { ssize_t w = send(fd, b + o, (size_t)r - o, MSG_NOSIGNAL); if (w <= 0) goto out; o += (size_t)w; } } out: close(fd); return NULL; }
static void *echo_main(void *a) { int l = (int)(intptr_t)a; for (;;) { struct sockaddr_in p; socklen_t pl = sizeof p; int c = accept(l, (struct sockaddr *)&p, &pl); if (c < 0) continue; atomic_store(&dest_peer, p.sin_addr.s_addr); atomic_fetch_add(&dest_conns, 1); pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_create(&t, &at, echo_conn, (void *)(intptr_t)c); } return NULL; }
static int listen_on(const char *ip, int port) { int l = socket(AF_INET, SOCK_STREAM, 0); int one = 1; setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one); struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = IP(ip) }; if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 64)) { perror("listen"); exit(2); } return l; }

/* the tap: a plain forwarder between the client and the first relay that keeps every byte it carries */
static uint8_t *tap_buf; static size_t tap_n; static pthread_mutex_t tap_mu = PTHREAD_MUTEX_INITIALIZER;
typedef struct { int a, b; } pr_t;
static void *tap_dir(void *x) { pr_t *p = x; uint8_t b[4096]; ssize_t r; while ((r = recv(p->a, b, sizeof b, 0)) > 0) { pthread_mutex_lock(&tap_mu); if (tap_n + (size_t)r < (8u << 20)) { memcpy(tap_buf + tap_n, b, (size_t)r); tap_n += (size_t)r; } pthread_mutex_unlock(&tap_mu); if (send(p->b, b, (size_t)r, MSG_NOSIGNAL) <= 0) break; } shutdown(p->b, SHUT_RDWR); shutdown(p->a, SHUT_RDWR); free(p); return NULL; }
static void *tap_main(void *a) { int l = (int)(intptr_t)a; for (;;) { int c = accept(l, NULL, NULL); if (c < 0) continue; int u = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in t = { .sin_family = AF_INET, .sin_port = htons(29001), .sin_addr.s_addr = IP("127.0.0.11") }; if (connect(u, (struct sockaddr *)&t, sizeof t)) { close(c); close(u); continue; } pr_t *p1 = malloc(sizeof *p1), *p2 = malloc(sizeof *p2); p1->a = c; p1->b = u; p2->a = u; p2->b = c; pthread_t x; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_create(&x, &at, tap_dir, p1); pthread_create(&x, &at, tap_dir, p2); } return NULL; }

static int exchange(int fd, const uint8_t *msg, size_t n, uint8_t *back) {
    struct timeval to = { 10, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
    size_t sent = 0, got = 0;
    while (got < n) {
        if (sent < n) { size_t c = n - sent > 8192 ? 8192 : n - sent; ssize_t w = send(fd, msg + sent, c, MSG_NOSIGNAL); if (w <= 0) return -1; sent += (size_t)w; }
        struct timeval z = { 0, 0 }; fd_set s; FD_ZERO(&s); FD_SET(fd, &s); int ready = select(fd + 1, &s, NULL, NULL, sent < n ? &z : &to);
        if (ready > 0) { ssize_t r = recv(fd, back + got, n - got, 0); if (r <= 0) return -1; got += (size_t)r; } else if (sent >= n) return -1;
    }
    return 0;
}
typedef struct { zh_onion_hop_t *h; int ok; } par_t;
static void *par_main(void *a) { par_t *p = a; uint8_t m[20000], b[20000]; for (int i = 0; i < 20000; i++) m[i] = (uint8_t)(rand() >> 5); int fd = zh_onion_open(p->h, 3, IP("127.0.0.20"), 29200, IP("127.0.0.9")); if (fd < 0) return NULL; p->ok = exchange(fd, m, sizeof m, b) == 0 && !memcmp(m, b, sizeof m); close(fd); return NULL; }

int main(void) {
    uint8_t k1[32], k2[32], k3[32], bad[32]; for (int i = 0; i < 32; i++) { k1[i] = (uint8_t)(i * 3 + 1); k2[i] = (uint8_t)(i * 5 + 7); k3[i] = (uint8_t)(i * 11 + 2); bad[i] = (uint8_t)(i * 13 + 9); }
    tap_buf = malloc(8u << 20);
    pthread_t t; pthread_create(&t, NULL, echo_main, (void *)(intptr_t)listen_on("127.0.0.20", 29200));
    zh_onion_relay_t *r1 = zh_onion_relay_start(IP("127.0.0.11"), 29001, k1, IP("127.0.0.11"));
    zh_onion_relay_t *r2 = zh_onion_relay_start(IP("127.0.0.12"), 29002, k2, IP("127.0.0.12"));
    zh_onion_relay_t *r3 = zh_onion_relay_start(IP("127.0.0.13"), 29003, k3, IP("127.0.0.13"));
    if (!r1 || !r2 || !r3) { puts("FAIL relays did not start"); return 1; }
    pthread_create(&t, NULL, tap_main, (void *)(intptr_t)listen_on("127.0.0.30", 29100));
    usleep(100000);
    zh_onion_hop_t h[3] = { { IP("127.0.0.30"), 29100, {0} }, { IP("127.0.0.12"), 29002, {0} }, { IP("127.0.0.13"), 29003, {0} } };
    memcpy(h[0].key, k1, 32); memcpy(h[1].key, k2, 32); memcpy(h[2].key, k3, 32);

    int fd = zh_onion_open(h, 3, IP("127.0.0.20"), 29200, IP("127.0.0.9"));
    CHECK("1. a three-hop circuit opens", fd >= 0);
    enum { N = 300000 }; uint8_t *m = malloc(N), *b = malloc(N);
    const char *marker = "ONION-MARKER-HELLO-ONION-MARKER-HELLO"; for (int i = 0; i < N; i++) m[i] = (uint8_t)(rand() >> 7); memcpy(m + 1000, marker, strlen(marker));
    CHECK("2. 300000 bytes out and back through the destination, exact", fd >= 0 && exchange(fd, m, N, b) == 0 && !memcmp(m, b, N));
    if (fd >= 0) close(fd);
    CHECK("3. the destination saw the exit relay (127.0.0.13), not the client", atomic_load(&dest_peer) == IP("127.0.0.13"));
    CHECK("4. the exit saw the middle relay, the middle saw the first (no relay saw the client's address)", zh_onion_relay_last_peer(r3) == IP("127.0.0.12") && zh_onion_relay_last_peer(r2) == IP("127.0.0.11"));
    pthread_mutex_lock(&tap_mu);
    int leak = 0; size_t mk = strlen(marker); for (size_t i = 0; i + mk <= tap_n; i++) if (!memcmp(tap_buf + i, marker, mk)) leak = 1;
    uint8_t dst[4] = { 127, 0, 0, 20 }; int dleak = 0; for (size_t i = 0; i + 4 <= tap_n; i++) if (!memcmp(tap_buf + i, dst, 4)) dleak = 1;
    size_t seen = tap_n; pthread_mutex_unlock(&tap_mu);
    CHECK("5. on the first link: the marker text and the destination's address are nowhere in the bytes", seen > 600000 && !leak && !dleak);
    zh_onion_hop_t hb[3]; memcpy(hb, h, sizeof h); memcpy(hb[1].key, bad, 32);
    int fb = zh_onion_open(hb, 3, IP("127.0.0.20"), 29200, IP("127.0.0.9"));
    CHECK("6. a hop with the wrong secret drops the circuit", fb < 0);
    zh_onion_hop_t hu[3]; memcpy(hu, h, sizeof h); hu[2].port = 29099;
    CHECK("7. a hop that cannot be reached drops the circuit", zh_onion_open(hu, 3, IP("127.0.0.20"), 29200, IP("127.0.0.9")) < 0);
    int dead = zh_onion_open(h, 3, IP("127.0.0.20"), 29999, IP("127.0.0.9"));
    CHECK("8. a destination that refuses the connection drops the circuit", dead < 0);
    pthread_t th[40]; par_t pp[40]; for (int i = 0; i < 40; i++) { pp[i].h = h; pp[i].ok = 0; pthread_create(&th[i], NULL, par_main, &pp[i]); }
    int okc = 0; for (int i = 0; i < 40; i++) { pthread_join(th[i], NULL); okc += pp[i].ok; }
    CHECK("9. 40 circuits at once, 20000 bytes each, all exact", okc == 40);
    zh_onion_hop_t h1[1] = { { IP("127.0.0.13"), 29003, {0} } }; memcpy(h1[0].key, k3, 32);
    int f1 = zh_onion_open(h1, 1, IP("127.0.0.20"), 29200, IP("127.0.0.9")); uint8_t q[100], qb[100]; memset(q, 7, node A);
    CHECK("10. a one-hop circuit works too", f1 >= 0 && exchange(f1, q, node A, qb) == 0 && !memcmp(q, qb, node A));
    puts(fails ? "FAILED" : "ALL PASSED"); return fails ? 1 : 0;
}
