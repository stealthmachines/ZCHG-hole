/*
 * zh_pipe.c - the hybrid pipe (aether/pipe_lib.c) as an optional peer transport.
 *
 * Off by default (ZH_PIPE=0). When on, every cluster frame this node sends to a peer whose pipe session is up - DNS forwarded between nodes (hdgl://),
 * tunnelled traffic, list sync, leases, gossip, whatever goes through zchg_client_send_frame() - is signed exactly as before and then carried on the
 * pipe instead of an HTTP POST: authenticated and encrypted datagrams over UDP, order-free, loss-tolerant, with the shared genome coding what it has seen.
 * When there is no session (peer down, behind NAT, not configured, pipe off) the frame goes the old way, so nothing is ever left without a path.
 *
 * Both ends carry the same signed frame, so the frame's own HMAC and CH-0 stamp are still checked on arrival, and the handler is the one the HTTP
 * path calls (zchg_server_handle_frame), run on the daemon's own select thread.
 *
 * The key is derived from the cluster secret (LN_CLUSTER_SECRET) with the tree's keyed mix; nothing new to configure.
 * A frame that needs the HTTP answer (a tunnel POLL from a peer behind NAT) always goes by HTTP.
 * What it carries: node-to-node traffic. A client's own query to this node, and this node's own queries to its upstream resolvers, are not node-to-node
 * and are unchanged.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zchg_transport.h"
#include "../aether/pipe_lib.h"
#include "../aether/ae4.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <time.h>

static pipe_ctx *g_pipe;
static int g_state;             /* 0 not tried, 1 running, -1 off or failed (not retried) */
static int g_port, g_peer_port;

static void on_msg(void *user, uint32_t peer_ip, const uint8_t *msg, size_t n) {
    (void)user;
    zchg_transport_server_t *srv = ZH.srv; if (!srv || n < zchg_FRAME_HEADER_SIZE) return;
    uint8_t *copy = malloc(n); if (!copy) return; memcpy(copy, msg, n);
    zchg_frame_t f; memset(&f, 0, sizeof f);
    int bad = zchg_frame_deserialize(copy, n, &f) != 0; free(copy); if (bad) return;
    if (zchg_hmac_verify_frame(&f, srv->cluster_secret, srv->secret_len) != 0 || !zchg_timestamp_is_valid(f.header.timestamp) ||
        (f.header.source_ip != 0 && f.header.source_ip != peer_ip && !zh_tunnel_nat_peer(f.header.source_ip) && !zh_converge_admits(f.header.source_ip))) { free(f.payload); return; }
    zchg_ch0_read(&srv->ch0, f.header.reserved);
    zchg_server_handle_frame(srv, -1, &f);
    free(f.payload);
}

static void start(void) {
    const char *e = getenv("ZH_PIPE"); g_state = -1;
    if (!e || !*e || !strcmp(e, "0") || !ZH.srv || !ZH.srv->cluster_secret || ZH.srv->secret_len == 0) return;
    const char *pp = getenv("ZH_PIPE_PORT"); int pv = pp ? atoi(pp) : 0;              /* the UDP port number: this node's own, and the peers' (the cluster's uniform-port convention) */
    g_port = pv > 0 ? pv : ZH.srv->port; g_peer_port = pv > 0 ? pv : (ZH.peer_port ? ZH.peer_port : ZH.srv->port);
    uint8_t t[64], key[32]; ae4_mix((const uint8_t *)ZH.srv->cluster_secret, ZH.srv->secret_len, "zh-pipe-key", 11, "", 0, t, 64); memcpy(key, t + 32, 32);   /* bytes 32.. (see aether/pipe_auth.h) */
    const char *dir = getenv("ZH_PIPE_DIR"); if (dir && *dir) mkdir(dir, 0700);
    const char *bind = getenv("ZH_PIPE_BIND"); char own[INET_ADDRSTRLEN] = "";
    if ((!bind || !*bind) && ZH.srv->local_ip) { inet_ntop(AF_INET, &ZH.srv->local_ip, own, sizeof own); bind = own; }   /* this node's own address: the source address peers expect */
    g_pipe = pipe_new(bind && *bind ? bind : NULL, g_port, key, sizeof key, dir && *dir ? dir : NULL, on_msg, NULL);
    memset(key, 0, sizeof key);
    if (g_pipe) { const char *cn = getenv("ZH_PIPE_CODEC"); int cv = pipe_codec_by_name(cn); if (cv < 0) fprintf(stderr, "[ZH] pipe: unknown ZH_PIPE_CODEC '%s', using hybrid\n", cn); pipe_set_codec(g_pipe, cv < 0 ? PIPE_CODEC_HYBRID : cv); }
    if (!g_pipe) { fprintf(stderr, "[ZH] pipe: could not bind UDP port %d, pipe off\n", g_port); return; }
    g_state = 1; fprintf(stderr, "[ZH] pipe: on, UDP port %d, genome dir %s\n", g_port, dir && *dir ? dir : "(none, in memory)");
}

void zh_pipe_fill_fds(fd_set *rd, int *maxfd) { if (g_state == 1) { int fd = pipe_fd(g_pipe); FD_SET(fd, rd); if (fd > *maxfd) *maxfd = fd; } }
void zh_pipe_tick(void) {
    if (g_state == 0 && ZH.srv) start();
    if (g_state != 1) return;
    { static char last[24]; const char *cn = getenv("ZH_PIPE_CODEC"); if (!cn) cn = ""; if (strcmp(last, cn)) { snprintf(last, sizeof last, "%s", cn); int cv = pipe_codec_by_name(cn); if (cv < 0) fprintf(stderr, "[ZH] pipe: unknown ZH_PIPE_CODEC '%s', using hybrid\n", cn); pipe_set_codec(g_pipe, cv < 0 ? PIPE_CODEC_HYBRID : cv); } }   /* the codec is live: a change applies at the next tick */
    for (int i = 0; i < ZH.peer_count; i++) pipe_add_peer(g_pipe, ZH.peers[i], g_peer_port);
    static char rxl[256]; static int rxinit; if (!rxinit) { rxinit = 1; const char *e = getenv("ZH_PIPE_PEERS"); snprintf(rxl, sizeof rxl, "%s", e ? e : ""); }
    { char tmp[256]; memcpy(tmp, rxl, sizeof tmp); for (char *t = strtok(tmp, ", "); t; t = strtok(NULL, ", ")) { struct in_addr a; if (inet_pton(AF_INET, t, &a) == 1) pipe_add_peer_rx(g_pipe, a.s_addr); } }   /* peers behind NAT, as the address we see them at */
    pipe_run(g_pipe, 0);
    static time_t last; time_t t = time(NULL);
    if (t - last >= 300) { last = t; pipe_stats s; pipe_stats_get(g_pipe, &s);
        fprintf(stderr, "[ZH] pipe: %llu msgs out, %llu in; wire %llu B out, %llu B in; resends %llu; sessions %llu out, %llu in\n", (unsigned long long)s.msgs_out, (unsigned long long)s.msgs_in,
                (unsigned long long)s.wire_out, (unsigned long long)s.wire_in, (unsigned long long)s.resends, (unsigned long long)s.sessions_out, (unsigned long long)s.sessions_in); }
}
int zh_pipe_ready(uint32_t peer_ip) { return g_state == 1 && pipe_up(g_pipe, peer_ip); }
int zh_pipe_send(uint32_t peer_ip, const uint8_t *msg, size_t len) { return g_state == 1 ? pipe_send(g_pipe, peer_ip, msg, len) : -1; }
void zh_pipe_json(zh_sb_t *sb) {                                     /* for /api/peers */
    if (g_state != 1) { zh_sb_printf(sb, "{\"on\":false}"); return; }
    pipe_stats s; pipe_stats_get(g_pipe, &s);
    zh_sb_printf(sb, "{\"on\":true,\"port\":%d,\"msgs_out\":%llu,\"msgs_in\":%llu,\"bytes_out\":%llu,\"bytes_in\":%llu,\"wire_out\":%llu,\"wire_in\":%llu,\"resends\":%llu,\"sessions_out\":%llu,\"sessions_in\":%llu,\"up\":[",
        g_port, (unsigned long long)s.msgs_out, (unsigned long long)s.msgs_in, (unsigned long long)s.bytes_out, (unsigned long long)s.bytes_in, (unsigned long long)s.wire_out, (unsigned long long)s.wire_in,
        (unsigned long long)s.resends, (unsigned long long)s.sessions_out, (unsigned long long)s.sessions_in);
    int k = 0; for (int i = 0; i < ZH.peer_count; i++) if (pipe_up(g_pipe, ZH.peers[i])) { char b[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &ZH.peers[i], b, sizeof b); zh_sb_printf(sb, "%s\"%s\"", k++ ? "," : "", b); }
    zh_sb_printf(sb, "]}");
}
void zh_pipe_stop(void) { if (g_state == 1) { pipe_free(g_pipe); g_pipe = NULL; g_state = -1; } }
