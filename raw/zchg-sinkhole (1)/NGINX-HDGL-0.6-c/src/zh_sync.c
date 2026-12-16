/*
 * zh_sync.c - custom allow/deny list replication between sinkhole nodes.
 * Replaces gravity-sync / Orbital Sync (ssh + rsync + sqlite copy) with signed
 * ZCHG FILESWAP frames over the existing HTTP front door:
 *
 *   - every entry carries a wall-clock mtime; merge is last-writer-wins
 *   - deletes are tombstones so they propagate instead of being resurrected
 *   - changes are pushed ~2 s after they happen; a full push repeats every
 *     ZH_SYNC_INTERVAL seconds (anti-entropy, heals missed pushes and new nodes)
 *   - frames are signed with LN_CLUSTER_SECRET (HMAC-SHA256) and replay-limited
 *     to a +/-30 s window by the receiving ZCHG front door
 *
 * Clocks must be roughly in sync (NTP) for last-writer-wins to behave.
 * Downloaded gravity lists are NOT shipped: every node fetches its own copy.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SYNC_MAGIC      "ZHS2\n"
#define SYNC_MAGIC_V1   "ZHS1\n"
#define SYNC_CHUNK      5800            /* keeps header+frame under the front door's 8 KB read buffer */
#define SYNC_IO_MS      400

static int    g_dirty;
static time_t g_dirty_since;

void zh_sync_mark_dirty(void) {
    if (!g_dirty) { g_dirty = 1; g_dirty_since = time(NULL); }
}

static int wait_fd(int fd, short ev, int ms) {
    struct pollfd p = { .fd = fd, .events = ev };
    int r;
    do { r = poll(&p, 1, ms); } while (r < 0 && errno == EINTR);
    return r > 0 && (p.revents & ev);
}

static int peer_post(uint32_t peer_ip, const uint8_t *payload, size_t plen) {
    if (!ZH.srv) return -1;
    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = ZCHG_FRAME_VERSION;
    f.header.type = zchg_FRAME_FILESWAP;
    f.header.strand_id = zchg_phi_tau_to_strand(zchg_compute_phi_tau("zh/custom", 9));
    f.header.source_ip = ZH.srv->local_ip;
    f.header.payload_len = (uint32_t)plen;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.payload = (uint8_t *)payload;
    f.payload_len = plen;
    f.header.reserved = (uint32_t)zchg_ch0_stamp(&ZH.srv->ch0);   /* see zchg_ch0.h - stamp before signing */
    if (zchg_hmac_sign_frame(&f, ZH.srv->cluster_secret, ZH.srv->secret_len) != 0) return -1;

    uint8_t *frame = NULL;
    size_t flen = 0;
    if (zchg_frame_serialize(&f, &frame, &flen) != 0) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { free(frame); return -1; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    {   /* peers compare the frame's source_ip with the TCP source: send from our node address */
        struct sockaddr_in src = { .sin_family = AF_INET, .sin_addr.s_addr = ZH.srv->local_ip };
        (void)bind(fd, (struct sockaddr *)&src, sizeof(src));      /* best effort (NAT / not-local address) */
    }
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(ZH.peer_port), .sin_addr.s_addr = peer_ip };
    int rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (rc != 0 && errno != EINPROGRESS) { close(fd); free(frame); return -1; }
    if (rc != 0) {
        int err = 0; socklen_t el = sizeof(err);
        if (!wait_fd(fd, POLLOUT, SYNC_IO_MS) || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) {
            close(fd); free(frame); return -1;
        }
    }

    char ipt[INET_ADDRSTRLEN];
    struct in_addr ia = { .s_addr = peer_ip };
    inet_ntop(AF_INET, &ia, ipt, sizeof(ipt));
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
                      "POST zchg://%s/frame HTTP/1.1\r\nHost: %s\r\n"
                      "Content-Type: application/octet-stream\r\nContent-Length: %zu\r\n"
                      "Connection: close\r\n\r\n", ipt, ipt, flen);
    size_t total = (size_t)hl + flen;
    uint8_t *req = (uint8_t *)malloc(total);
    if (!req) { close(fd); free(frame); return -1; }
    memcpy(req, hdr, (size_t)hl);
    memcpy(req + hl, frame, flen);
    free(frame);

    size_t sent = 0;
    while (sent < total) {
        if (!wait_fd(fd, POLLOUT, SYNC_IO_MS)) break;
        ssize_t w = send(fd, req + sent, total - sent, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EAGAIN || errno == EINTR) continue; break; }
        sent += (size_t)w;
    }
    free(req);
    int ok = 0;
    if (sent == total && wait_fd(fd, POLLIN, SYNC_IO_MS)) {
        char resp[64];
        ssize_t r = recv(fd, resp, sizeof(resp) - 1, MSG_DONTWAIT);
        if (r > 12) { resp[r] = '\0'; ok = strstr(resp, " 204 ") != NULL || strstr(resp, " 200 ") != NULL; }
    }
    close(fd);
    return ok ? 0 : -1;
}

static void flush_chunk(zh_sb_t *sb) {
    if (sb->len <= strlen(SYNC_MAGIC)) return;
    for (int i = 0; i < ZH.peer_count; i++) {
        if (peer_post(ZH.peers[i], (const uint8_t *)sb->p, sb->len) == 0) ZH.sync_pushed++;
    }
}

void zh_sync_push_now(void) {
    g_dirty = 0;
    ZH.sync_last_push = time(NULL);
    if (ZH.peer_count == 0) return;

    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "%s", SYNC_MAGIC);
    for (int l = 0; l < 2; l++) {
        const zh_list_t *lst = zh_custom_get(l);
        for (size_t i = 0; lst && i < lst->n; i++) {
            const zh_entry_t *e = &lst->v[i];
            zh_sb_printf(&sb, "F\t%s\t%d\t%d\t%llu\t%u\t%s\t%s\n", l == ZH_LIST_DENY ? "deny" : "allow",
                         e->kind, e->deleted, (unsigned long long)e->mtime_ms, (unsigned)e->groups, e->domain, e->comment);
            if (sb.len >= SYNC_CHUNK) {
                flush_chunk(&sb);
                sb.len = 0;
                zh_sb_printf(&sb, "%s", SYNC_MAGIC);
            }
        }
    }
    flush_chunk(&sb);
    zh_sb_free(&sb);
}

int zh_sync_apply(const uint8_t *payload, size_t len) {
    size_t ml = strlen(SYNC_MAGIC);
    if (!payload || len <= ml || (memcmp(payload, SYNC_MAGIC, ml) != 0 && memcmp(payload, SYNC_MAGIC_V1, ml) != 0)) return -1;
    char *copy = (char *)malloc(len - ml + 1);
    if (!copy) return -1;
    memcpy(copy, payload + ml, len - ml);
    copy[len - ml] = '\0';
    int applied = 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *fld[8] = {0};
        int n = 0;
        char *s2 = NULL;
        for (char *t = strtok_r(line, "\t", &s2); t && n < 8; t = strtok_r(NULL, "\t", &s2)) fld[n++] = t;
        if (n < 6) continue;
        int list = strcmp(fld[1], "allow") == 0 ? ZH_LIST_ALLOW : ZH_LIST_DENY;
        int rc = 0;
        if (strcmp(fld[0], "F") == 0 && n >= 7)
            rc = zh_custom_add(list, fld[6], atoi(fld[2]), (uint8_t)atoi(fld[5]), n >= 8 ? fld[7] : "", strtoull(fld[4], NULL, 10), atoi(fld[3]), 1);
        else if (strcmp(fld[0], "E") == 0)
            rc = zh_custom_add(list, fld[5], atoi(fld[2]) ? ZH_K_WILDCARD : ZH_K_EXACT, 0xFF, n >= 7 ? fld[6] : "", strtoull(fld[4], NULL, 10), atoi(fld[3]), 1);
        if (rc == 1) applied++;
    }
    free(copy);
    ZH.sync_applied += (uint64_t)applied;
    return applied;
}

int zh_server_handle_sync_frame(const zchg_frame_t *frame) {
    if (!frame || !frame->payload) return 0;
    return zh_sync_apply(frame->payload, frame->payload_len) >= 0 ? 0 : -1;
}

int zh_sync_init(void) {
    g_dirty = 0;
    ZH.sync_last_push = time(NULL);
    return 0;
}

void zh_sync_tick(time_t now) {
    if (ZH.peer_count == 0) return;
    if ((g_dirty && now - g_dirty_since >= 2) ||
        (ZH.sync_interval > 0 && now - ZH.sync_last_push >= ZH.sync_interval)) {
        zh_sync_push_now();
    }
}
