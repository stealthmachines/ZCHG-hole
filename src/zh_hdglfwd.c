/*
 * zh_hdglfwd.c - HDGL-carried DNS forwarding between cluster nodes.
 *
 * A ZH_UP_HDGL upstream ("hdgl://peer-ip") hands a raw DNS query to a sibling
 * cluster node as a zchg_FRAME_DNSFWD frame instead of speaking DNS/DoT/DoH to
 * it directly. Every frame already goes out HMAC-SHA256 signed and CH-0
 * stamped by zchg_transport_send_http_frame() before it touches the wire (see
 * zchg_ch0.h), so this is authenticated for free - no new keying, no new TLS
 * handshake, nothing visible on the wire that looks like a DNS query. The
 * sibling resolves it over its own real upstreams (never another hdgl://
 * upstream - see hdglfwd_req_run() below) or iteratively, and the answer
 * comes back the same way.
 *
 * Request and reply are two independent, fire-and-forget signed frames, not
 * a synchronous HTTP round trip - exactly the pattern zh_tunnel.c already
 * uses for OPEN/OPEN_ACK. That matters here specifically: the core transport
 * engine's frame dispatch runs on the single select() loop that also answers
 * DNS, so a handler that blocked on a real upstream round trip while holding
 * that loop would stall every other query on this node for the duration.
 * Instead, the receiving side resolves on a worker thread (same job-queue
 * worker pool DNS forwarding already uses) and sends the answer back as a
 * brand new outbound frame once it's ready; the requesting side's call
 * blocks only the one worker thread it already owns, waiting on the small
 * pending-request table below.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zchg_transport.h"
#include "zh_iter.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HDGLFWD_MAX_PENDING 64
#define HDGLFWD_MSG_MAX     1500   /* matches QUERY_MAX in zh_dns.c */
#define HDGLFWD_OUT_MAX      4096   /* matches RESP_MAX in zh_dns.c */

typedef struct __attribute__((packed)) {
    uint64_t corr_id;
    uint8_t  op;        /* 0 = request, 1 = reply ok, 2 = reply fail */
    uint16_t qlen;       /* bytes of DNS wire message that follow */
} hdglfwd_hdr_t;

enum { HFW_REQUEST = 0, HFW_REPLY_OK = 1, HFW_REPLY_FAIL = 2 };

/* One global table of in-flight requests THIS node is waiting on replies for.
 * All state lives here for the slot's whole lifetime (no per-request malloc,
 * no separate mutex/cond to create and tear down), so there's no window
 * where a late reply could touch memory the waiting thread has already
 * freed - the thing that made a per-job wait object tempting but unsafe. */
typedef struct {
    int      in_use;
    uint64_t corr_id;
    int      finished;
    int      out_len;                  /* valid once finished; <=0 = failure */
    uint8_t  out[HDGLFWD_OUT_MAX];
} hdglfwd_slot_t;

static hdglfwd_slot_t  g_slots[HDGLFWD_MAX_PENDING];
static pthread_mutex_t g_mx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

static uint64_t rand_corr_id(void) {
    uint64_t v = 0;
    for (int i = 0; i < 4; i++) v = (v << 16) | zh_rand16();
    return v ? v : 1;
}

static int send_hdglfwd_frame(uint32_t peer_ip, uint64_t corr_id, uint8_t op,
                              const uint8_t *msg, size_t mlen) {
    if (!ZH.srv) return -1;
    uint8_t payload[sizeof(hdglfwd_hdr_t) + HDGLFWD_OUT_MAX];
    if (sizeof(hdglfwd_hdr_t) + mlen > sizeof(payload)) return -1;
    hdglfwd_hdr_t h; h.corr_id = corr_id; h.op = op; h.qlen = (uint16_t)mlen;
    memcpy(payload, &h, sizeof(h));
    if (mlen) memcpy(payload + sizeof(h), msg, mlen);

    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = zchg_FRAME_VERSION;
    f.header.type = zchg_FRAME_DNSFWD;
    f.header.source_ip = ZH.srv->local_ip;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.payload = payload;
    f.payload_len = sizeof(h) + mlen;
    f.header.payload_len = (uint32_t)f.payload_len;

    if (zh_tunnel_nat_peer(peer_ip)) return zh_tunnel_outbox_put(peer_ip, &f);   /* behind NAT: nothing can dial it; the answer rides its next POLL */

    zchg_frame_t *resp = NULL;
    int rc = zchg_client_send_frame(ZH.srv, peer_ip, 0, &f, &resp, NULL);
    if (resp) { if (resp->payload) free(resp->payload); free(resp); }
    return rc;
}

int zh_hdglfwd_pending(void) {
    int n = 0;
    pthread_mutex_lock(&g_mx);
    for (int i = 0; i < HDGLFWD_MAX_PENDING; i++) if (g_slots[i].in_use) n++;
    pthread_mutex_unlock(&g_mx);
    return n;
}

/* ---- requesting side: blocks the calling worker thread -------------------- */

int zh_hdglfwd_exchange(const zh_upstream_t *up, const uint8_t *q, size_t qlen,
                        uint8_t *out, size_t cap, int timeout_ms) {
    if (!ZH.srv || (up->addr.fam != 4 && up->addr.fam != 6) || qlen == 0 || qlen > HDGLFWD_MSG_MAX) return -1;

    int idx = -1;
    uint64_t corr_id = rand_corr_id();
    pthread_mutex_lock(&g_mx);
    for (int i = 0; i < HDGLFWD_MAX_PENDING; i++) {
        if (!g_slots[i].in_use) {
            idx = i;
            memset(&g_slots[i], 0, sizeof(g_slots[i]));
            g_slots[i].in_use = 1;
            g_slots[i].corr_id = corr_id;
            break;
        }
    }
    pthread_mutex_unlock(&g_mx);
    if (idx < 0) return -1;     /* too many forwarded queries in flight at once */

    uint32_t peer_ip;
    { char at[64]; zh_addr_str(&up->addr, at, sizeof at); peer_ip = zh_key_from_text(at); if (peer_ip == 0) return -1; }   /* IPv4 as itself, IPv6 as its key */
    send_hdglfwd_frame(peer_ip, corr_id, HFW_REQUEST, q, qlen);
    /* A failed send above still falls through to the timed wait rather than
     * returning early: zchg_client_send_frame's pooled connection may report
     * failure on a stale socket even though the frame went out, or the reply
     * may be in flight via a path this call can't see. Either way the wait
     * below is bounded and correct either outcome. */

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec  += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&g_mx);
    int wrc = 0;
    while (!g_slots[idx].finished && wrc == 0) wrc = pthread_cond_timedwait(&g_cv, &g_mx, &ts);
    int ok = g_slots[idx].finished && g_slots[idx].out_len > 0 && (size_t)g_slots[idx].out_len <= cap;
    if (ok) memcpy(out, g_slots[idx].out, (size_t)g_slots[idx].out_len);
    int outlen = ok ? g_slots[idx].out_len : -1;
    g_slots[idx].in_use = 0;
    pthread_mutex_unlock(&g_mx);
    return outlen;
}

/* ---- receiving side: resolve on behalf of a peer, off the main thread ----- */

typedef struct { uint64_t corr_id; uint32_t peer_ip; } hdglfwd_req_ctx_t;

static void hdglfwd_req_run(zh_job_t *j) {
    int n = -1;
    /* Real upstreams only - never another hdgl:// peer, so a misconfigured
     * ring of nodes forwarding to each other can't loop forever. zh_upstream_
     * exchange() itself only speaks TCP/DoT/DoH; a plain UDP upstream needs
     * its own short blocking round trip since the main-thread async path
     * (zh_dns.c's launch()) isn't reachable from a worker thread. */
    for (int i = 0; i < ZH.up_count && n <= 0; i++) {
        zh_upstream_t *u = &ZH.up[i];
        if (u->proto == ZH_UP_HDGL) continue;
        if (u->proto == ZH_UP_UDP) {
            int fd = socket(u->addr.fam == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) continue;
            struct sockaddr_storage ss;
            socklen_t sl = zh_addr_to_sa(&u->addr, u->port, &ss);
            if (sendto(fd, j->in, j->in_len, 0, (struct sockaddr *)&ss, sl) < 0) { close(fd); continue; }
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            if (poll(&pfd, 1, 2000) > 0 && (pfd.revents & POLLIN)) {
                ssize_t r = recv(fd, j->out, sizeof(j->out), 0);
                if (r >= 12 && rd16(j->out) == rd16(j->in)) n = (int)r;
            }
            close(fd);
            continue;
        }
        n = zh_upstream_exchange(u, j->in, j->in_len, j->out, sizeof(j->out), 2000);
    }
    if (n <= 0 && ZH.iter_mode) n = zh_iterative_resolve(j->in, j->in_len, j->out, sizeof(j->out));
    j->out_len = n;
}

static void hdglfwd_req_done(zh_job_t *j) {
    hdglfwd_req_ctx_t *c = (hdglfwd_req_ctx_t *)j->ctx;
    if (j->out_len > 0) send_hdglfwd_frame(c->peer_ip, c->corr_id, HFW_REPLY_OK, j->out, (size_t)j->out_len);
    else                send_hdglfwd_frame(c->peer_ip, c->corr_id, HFW_REPLY_FAIL, NULL, 0);
    free(c);
}

int zh_hdglfwd_handle_frame(const zchg_frame_t *frame) {
    if (!frame || !frame->payload || frame->payload_len < sizeof(hdglfwd_hdr_t)) return -1;
    hdglfwd_hdr_t h;
    memcpy(&h, frame->payload, sizeof(h));
    size_t avail = frame->payload_len - sizeof(hdglfwd_hdr_t);
    if (h.qlen > avail || h.qlen > HDGLFWD_MSG_MAX) return -1;
    const uint8_t *msg = frame->payload + sizeof(h);
    uint32_t peer_ip = frame->header.source_ip;

    if (h.op == HFW_REQUEST) {
        if (!ZH.hdgl_upstream_accept || h.qlen < 12) return -1;   /* feature off, or malformed: silently drop */
        hdglfwd_req_ctx_t *ctx = (hdglfwd_req_ctx_t *)calloc(1, sizeof(*ctx));
        if (!ctx) return -1;
        ctx->corr_id = h.corr_id; ctx->peer_ip = peer_ip;
        zh_job_t *j = (zh_job_t *)calloc(1, sizeof(*j));
        if (!j) { free(ctx); return -1; }
        memcpy(j->in, msg, h.qlen);
        j->in_len = h.qlen;
        j->ctx = ctx;
        j->run = hdglfwd_req_run;
        j->done = hdglfwd_req_done;
        if (zh_worker_submit(j) != 0) { free(ctx); free(j); return -1; }
        return 0;
    }

    /* HFW_REPLY_OK / HFW_REPLY_FAIL: wake whichever worker thread is waiting
     * on this corr_id, if any - an unknown or already-timed-out corr_id is
     * simply dropped, which is the correct behavior either way. */
    pthread_mutex_lock(&g_mx);
    for (int i = 0; i < HDGLFWD_MAX_PENDING; i++) {
        if (g_slots[i].in_use && !g_slots[i].finished && g_slots[i].corr_id == h.corr_id) {
            if (h.op == HFW_REPLY_OK && h.qlen > 0 && h.qlen <= sizeof(g_slots[i].out)) {
                memcpy(g_slots[i].out, msg, h.qlen);
                g_slots[i].out_len = (int)h.qlen;
            } else {
                g_slots[i].out_len = -1;
            }
            g_slots[i].finished = 1;
            break;
        }
    }
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mx);
    return 0;
}
