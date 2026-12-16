/*
 * zchg_transport.c - Native ZCHG Peer Transport
 *
 * Peer communication for v0.6-c uses HTTP/1.1 over pooled sockets.
 * This keeps the external edge native while preserving a simple
 * request/response model for peer forwarding and health traffic.
 */

#include "zchg_transport.h"
#include "zchg_hole.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef zchg_CLIENT_READ_BUF
#define zchg_CLIENT_READ_BUF 16384
#endif

#ifndef zchg_CLIENT_HTTP_PORT_DEFAULT
#define zchg_CLIENT_HTTP_PORT_DEFAULT 8080
#endif

static zchg_connection_pool_t *zchg_transport_find_pool(zchg_transport_server_t *server, uint32_t peer_ip) {
    if (!server || !server->peer_pools) {
        return NULL;
    }

    for (uint32_t i = 0; i < server->pool_count; i++) {
        if (server->peer_pools[i].peer_ip == peer_ip) {
            return &server->peer_pools[i];
        }
    }

    return NULL;
}

static zchg_connection_pool_t *zchg_transport_get_or_create_pool(zchg_transport_server_t *server, uint32_t peer_ip) {
    zchg_connection_pool_t *pool = zchg_transport_find_pool(server, peer_ip);
    if (pool) {
        return pool;
    }

    zchg_connection_pool_t *resized = (zchg_connection_pool_t *)realloc(
        server->peer_pools,
        (server->pool_count + 1) * sizeof(*server->peer_pools)
    );
    if (!resized) {
        return NULL;
    }

    server->peer_pools = resized;
    pool = &server->peer_pools[server->pool_count++];
    memset(pool, 0, sizeof(*pool));
    pool->peer_ip = peer_ip;
    pool->created_at = time(NULL);
    return pool;
}

static int __attribute__((unused)) zchg_transport_socket_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

int zchg_transport_socket_connect(uint32_t peer_ip, uint16_t peer_port, uint32_t local_ip) {
    if (zh_seal_enabled()) return zh_seal_dial(peer_ip, local_ip);     /* the link is sealed (zh_seal.c): no HTTP on the wire between nodes */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    /* Every peer call runs on the single event-loop thread. Two nodes that
     * call each other at the same moment (gossip fires on the same 30 s
     * cycle on nodes started together) each block reading a reply the
     * other is too busy to send - a mutual deadlock that also stops DNS on
     * both. Bound every connect/send/recv on this socket so the worst case
     * is a missed exchange, never a frozen node. */
    struct timeval io_to = { 1, 500000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &io_to, sizeof(io_to));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &io_to, sizeof(io_to));
    /* Each request goes out as two writes (HTTP header, then the frame);
     * with Nagle on, the second waits for the peer's delayed ACK (~40 ms)
     * on every frame, which capped the tunnel at ~20 frames a second. */
    int nodelay = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    if (local_ip != 0) {
        /* Bind the outgoing source address explicitly to this node's own
         * address before connecting. Without this, a multi-homed host (or,
         * as in a loopback-alias test, several node identities on one box)
         * lets the kernel pick whichever source address its routing happens
         * to prefer for the destination - which can silently differ from
         * LN_LOCAL_NODE. The receiving peer compares the frame's own
         * header.source_ip against the TCP connection's actual peer address
         * (zchg_http_peer_ip_from_fd) and drops anything that doesn't match,
         * so a wrong source address here doesn't error here - it just makes
         * every frame this node sends look forged and get silently rejected
         * on arrival. zh_sync.c's own hand-rolled peer_post() already works
         * around this the same way; this makes the shared client path do it
         * too, for every frame type that goes through it (gossip, sync,
         * tunnel, DNS-forward, and anything future). Best-effort: a bind
         * failure (e.g. local_ip not actually assigned to any interface on
         * this host) falls through to an unbound connect rather than
         * failing outright. */
        struct sockaddr_in src;
        memset(&src, 0, sizeof(src));
        src.sin_family = AF_INET;
        src.sin_addr.s_addr = local_ip;
        (void)bind(fd, (struct sockaddr *)&src, sizeof(src));
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer_port);
    addr.sin_addr.s_addr = peer_ip;

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static ssize_t zchg_transport_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t rc = send(fd, buf + written, len - written, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            break;
        }
        written += (size_t)rc;
    }
    return (ssize_t)written;
}

static ssize_t __attribute__((unused)) zchg_transport_read_all(int fd, uint8_t *buf, size_t len) {
    size_t read_total = 0;
    while (read_total < len) {
        ssize_t rc = recv(fd, buf + read_total, len - read_total, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            break;
        }
        read_total += (size_t)rc;
    }
    return (ssize_t)read_total;
}

static int zchg_transport_send_http_frame(zchg_transport_server_t *server,
                                          uint32_t peer_ip,
                                          uint16_t peer_port,
                                          zchg_frame_t *frame,
                                          zchg_frame_t **out_response,
                                          int *out_status) {
    if (!server || !frame) {
        return -1;
    }
    if (zh_tunnel_nat_peer(peer_ip)) {
        return -1;              /* behind NAT: it dials us; never wait on a dial that cannot connect */
    }

    /* CH-0: stamp header.reserved before signing, so the frame's own HMAC
     * covers it for free - see zchg_ch0.h. */
    frame->header.reserved = (uint32_t)zchg_ch0_stamp(&server->ch0);

    if (zchg_hmac_sign_frame(frame, server->cluster_secret, server->secret_len) != 0) {
        return -1;
    }

    uint8_t *frame_buf = NULL;
    size_t frame_len = 0;
    if (zchg_frame_serialize(frame, &frame_buf, &frame_len) != 0) {
        return -1;
    }

    zchg_connection_pool_t *pool = zchg_transport_get_or_create_pool(server, peer_ip);
    if (!pool) {
        free(frame_buf);
        return -1;
    }

    int fd = -1;
    int unpooled_fd = -1;
    int reused = 0;
    int retried = 0;
pick_connection:
    fd = -1;
    for (uint32_t i = 0; i < pool->conn_count; i++) {
        zchg_pooled_conn_t *conn = &pool->connections[i];
        if (!conn->is_valid) {
            continue;
        }
        if (conn->peer_port != peer_port) {
            continue;
        }
        if ((time(NULL) - conn->last_used) > (time_t)zchg_KEEP_ALIVE_TTL) {
            close(conn->fd);
            conn->is_valid = 0;
            continue;
        }
        fd = conn->fd;
        reused = 1;
        conn->request_count += 1;
        conn->last_used = time(NULL);
        pool->total_reused += 1;
        break;
    }

    if (fd < 0) {
        reused = 0;
        fd = zchg_transport_socket_connect(peer_ip, peer_port, server->local_ip);
        if (fd < 0) {
            free(frame_buf);
            return -1;
        }

        zchg_pooled_conn_t *slot = NULL;
        for (uint32_t i = 0; i < pool->conn_count; i++) {   /* reuse a dead slot before growing */
            if (!pool->connections[i].is_valid) { slot = &pool->connections[i]; break; }
        }
        if (!slot && pool->conn_count < zchg_MAX_POOL_SIZE) slot = &pool->connections[pool->conn_count++];
        if (!slot) {
            unpooled_fd = fd;                                  /* pool full: close it when done, don't leak it */
        } else {
            memset(slot, 0, sizeof(*slot));
            slot->fd = fd;
            slot->peer_ip = peer_ip;
            slot->peer_port = peer_port;
            slot->created_at = time(NULL);
            slot->last_used = slot->created_at;
            slot->request_count = 1;
            slot->is_valid = 1;
            pool->total_new += 1;
        }
    }

    char peer_text[64];
    struct in_addr peer_addr;
    peer_addr.s_addr = peer_ip;
    snprintf(peer_text, sizeof(peer_text), "%s", inet_ntoa(peer_addr));

    char header[512];
    int header_len = snprintf(
        header,
        sizeof(header),
        "POST zchg://%s/frame HTTP/1.1\r\n"
        "Host: %u\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: %zu\r\n"
        "Connection: keep-alive\r\n"
        "X-ZCHG-Scheme: zchg://\r\n"
        "X-ZCHG-Mode: native-c\r\n"
        "\r\n",
        peer_text,
        peer_ip,
        frame_len
    );
    if (header_len < 0) {
        free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
        return -1;
    }

    if (zchg_transport_write_all(fd, (const uint8_t *)header, (size_t)header_len) < 0 ||
        zchg_transport_write_all(fd, frame_buf, frame_len) < 0) {
        if (reused && !retried) {           /* the peer closed an idle pooled connection: redial once */
            zchg_pool_invalidate_connection(pool, fd);
            retried = 1;
            if (unpooled_fd >= 0) { close(unpooled_fd); unpooled_fd = -1; }
            goto pick_connection;
        }
        free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
        if (out_response) {
            *out_response = NULL;
        }
        return -1;
    }

    /* Read response status and body. We keep this intentionally simple. */
    char response_buf[zchg_CLIENT_READ_BUF];
    ssize_t response_len = recv(fd, response_buf, sizeof(response_buf) - 1, 0);
    if (response_len == 0 || (response_len < 0 && (errno == ECONNRESET || errno == EPIPE))) {
        /* Closed under us: on a reused pooled connection the frame never
         * reached the peer, so send it again on a fresh one. A closed
         * connection used to count as success and silently drop the frame. */
        zchg_pool_invalidate_connection(pool, fd);
        if (reused && !retried) {
            retried = 1;
            if (unpooled_fd >= 0) { close(unpooled_fd); unpooled_fd = -1; }
            goto pick_connection;
        }
        free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
        return -1;
    }
    if (response_len < 0) {
        free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
        return -1;
    }
    response_buf[response_len] = '\0';

    /* "got some bytes back" and "the peer accepted the frame" are different
     * things (a 403 source-ip-mismatch or a 401 both still arrive as bytes) -
     * parse the real status line so callers that care (zh_sync.c's push
     * accounting) don't have to hand-roll their own HTTP client just to see
     * it, the way this function used to force them to. */
    if (out_status) {
        *out_status = -1;
        if (strncmp(response_buf, "HTTP/", 5) == 0) {
            const char *sp = strchr(response_buf, ' ');
            if (sp) *out_status = atoi(sp + 1);
        }
    }

    if (out_response) {
        zchg_frame_t *response = (zchg_frame_t *)calloc(1, sizeof(*response));
        if (!response) {
            free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
            return -1;
        }

        response->header.version = zchg_FRAME_VERSION;
        response->header.type = zchg_FRAME_ACK;
        response->header.timestamp = (uint64_t)time(NULL) * 1000ULL;
        response->payload_len = 0;
        response->payload = NULL;
        *out_response = response;
    }

    free(frame_buf); if (unpooled_fd >= 0) close(unpooled_fd);
    return 0;
}

/* Sign a frame and render it as the exact bytes of a POST /frame request,
 * for callers that keep their own connection and do not wait for each
 * reply (the hdgl:// tunnel lanes). The caller frees *out. */
int zchg_frame_build_http(zchg_transport_server_t *server, uint32_t peer_ip, zchg_frame_t *frame,
                          uint8_t **out, size_t *out_len) {
    if (!server || !frame || !out || !out_len) return -1;
    frame->header.reserved = (uint32_t)zchg_ch0_stamp(&server->ch0);
    if (zchg_hmac_sign_frame(frame, server->cluster_secret, server->secret_len) != 0) return -1;
    uint8_t *fb = NULL; size_t fl = 0;
    if (zchg_frame_serialize(frame, &fb, &fl) != 0) return -1;
    struct in_addr pa; pa.s_addr = peer_ip;
    char header[512];
    int hl = snprintf(header, sizeof(header),
        "POST zchg://%s/frame HTTP/1.1\r\n"
        "Host: %u\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: %zu\r\n"
        "Connection: keep-alive\r\n"
        "X-ZCHG-Scheme: zchg://\r\n"
        "X-ZCHG-Mode: native-c\r\n"
        "\r\n", inet_ntoa(pa), peer_ip, fl);
    if (hl < 0 || (size_t)hl >= sizeof(header)) { free(fb); return -1; }
    uint8_t *buf = malloc((size_t)hl + fl);
    if (!buf) { free(fb); return -1; }
    memcpy(buf, header, (size_t)hl);
    memcpy(buf + hl, fb, fl);
    free(fb);
    *out = buf; *out_len = (size_t)hl + fl;
    return 0;
}

int zchg_pool_get_connection(zchg_connection_pool_t *pool, int *out_fd) {
    if (!pool || !out_fd) {
        return -1;
    }

    for (uint32_t i = 0; i < pool->conn_count; i++) {
        zchg_pooled_conn_t *conn = &pool->connections[i];
        if (!conn->is_valid) {
            continue;
        }
        if ((time(NULL) - conn->last_used) > (time_t)zchg_KEEP_ALIVE_TTL) {
            close(conn->fd);
            conn->is_valid = 0;
            continue;
        }
        conn->last_used = time(NULL);
        conn->request_count += 1;
        *out_fd = conn->fd;
        pool->total_reused += 1;
        return 0;
    }

    *out_fd = -1;
    return -1;
}

void zchg_pool_return_connection(zchg_connection_pool_t *pool, int fd) {
    if (!pool || fd < 0) {
        return;
    }

    for (uint32_t i = 0; i < pool->conn_count; i++) {
        zchg_pooled_conn_t *conn = &pool->connections[i];
        if (conn->fd == fd) {
            conn->last_used = time(NULL);
            conn->is_valid = 1;
            return;
        }
    }
}

void zchg_pool_invalidate_connection(zchg_connection_pool_t *pool, int fd) {
    if (!pool || fd < 0) {
        return;
    }

    for (uint32_t i = 0; i < pool->conn_count; i++) {
        zchg_pooled_conn_t *conn = &pool->connections[i];
        if (conn->is_valid && conn->fd == fd) {   /* a dead slot may still hold a reused fd number */
            close(conn->fd);
            conn->is_valid = 0;
            conn->error_count += 1;
            return;
        }
    }
}

int zchg_client_connect_to_peer(zchg_transport_server_t *server, uint32_t peer_ip, uint16_t peer_port) {
    if (!server) {
        return -1;
    }

    zchg_connection_pool_t *pool = zchg_transport_get_or_create_pool(server, peer_ip);
    if (!pool) {
        return -1;
    }

    int fd = -1;
    if (zchg_pool_get_connection(pool, &fd) == 0) {
        return fd;
    }

    fd = zchg_transport_socket_connect(peer_ip, peer_port, server->local_ip);
    if (fd < 0) {
        return -1;
    }

    if (pool->conn_count < zchg_MAX_POOL_SIZE) {
        zchg_pooled_conn_t *slot = &pool->connections[pool->conn_count++];
        memset(slot, 0, sizeof(*slot));
        slot->fd = fd;
        slot->peer_ip = peer_ip;
        slot->peer_port = peer_port;
        slot->created_at = time(NULL);
        slot->last_used = slot->created_at;
        slot->request_count = 1;
        slot->is_valid = 1;
        pool->total_new += 1;
    }

    return fd;
}

int zchg_client_send_frame(zchg_transport_server_t *server,
                           uint32_t peer_ip,
                           uint16_t peer_port,
                           zchg_frame_t *frame,
                           zchg_frame_t **out_response,
                           int *out_status) {
    /* peer_port == 0 means "this cluster's uniform port" (the documented
     * convention - LN_HTTP_PORT/ZH_PEER_PORT configured identically on every
     * node), i.e. our own server->port; callers that track a genuinely
     * different per-peer port (zh_sync.c's ZH_PEER_PORT, which the settings
     * registry and dashboard both expose as independently editable) pass it
     * explicitly instead of relying on that assumption silently holding. */
    if (peer_port == 0) peer_port = server ? server->port : zchg_CLIENT_HTTP_PORT_DEFAULT;
    /* The hybrid pipe, when a session to this peer is up: the same signed frame, carried as authenticated encrypted datagrams. Not for a frame that needs the HTTP
     * answer (a tunnel POLL from behind NAT). Queued is answered like the 204 the HTTP path gives; no session, or any failure: the HTTP path below, re-signed. */
    if (server && frame && zh_pipe_ready(peer_ip) && !(frame->header.type == zchg_FRAME_TUNNEL && frame->payload_len > 4 && frame->payload[4] == 7)) {
        frame->header.reserved = (uint32_t)zchg_ch0_stamp(&server->ch0);
        uint8_t *pb = NULL; size_t pl = 0;
        if (zchg_hmac_sign_frame(frame, server->cluster_secret, server->secret_len) == 0 && zchg_frame_serialize(frame, &pb, &pl) == 0) {
            int pr = zh_pipe_send(peer_ip, pb, pl); free(pb);
            if (pr == 0) { if (out_response) *out_response = NULL; if (out_status) *out_status = 204; return 0; }
        }
    }
    int rc = zchg_transport_send_http_frame(server, peer_ip, peer_port, frame, out_response, out_status);
    if (rc != 0) {
        if (server && server->peer_pools) {
            zchg_connection_pool_t *pool = zchg_transport_find_pool(server, peer_ip);
            if (pool) {
                for (uint32_t i = 0; i < pool->conn_count; i++) {
                    if (pool->connections[i].is_valid) {
                        zchg_pool_invalidate_connection(pool, pool->connections[i].fd);
                    }
                }
            }
        }
    }
    return rc;
}

int zchg_client_send_batch(zchg_transport_server_t *server,
                           uint32_t peer_ip,
                           uint16_t peer_port,
                           zchg_frame_t **frames,
                           uint32_t frame_count,
                           zchg_frame_t **out_responses) {
    if (!server || !frames || frame_count == 0) {
        return -1;
    }

    for (uint32_t i = 0; i < frame_count; i++) {
        zchg_frame_t *response = NULL;
        if (zchg_client_send_frame(server, peer_ip, peer_port, frames[i], &response, NULL) != 0) {
            return -1;
        }

        if (out_responses) {
            out_responses[i] = response;
        } else if (response) {
            if (response->payload) {
                free(response->payload);
            }
            free(response);
        }
    }

    return 0;
}

