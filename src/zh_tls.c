/*
 * zh_tls.c - everything that needs OpenSSL and blocking I/O.
 *
 * Client side (runs on worker threads):
 *   zh_upstream_exchange() speaks plain TCP, DNS-over-TLS (RFC 7858) and
 *   DNS-over-HTTPS (RFC 8484, HTTP/1.1 POST). DoT/DoH connections are kept per
 *   worker thread and reused. Certificates are verified (system CA store, or
 *   ZH_TLS_CA_FILE) against the configured name / IP.
 *
 * Server side:
 *   an HTTPS listener for the admin UI/API. The certificate is generated on first
 *   start (EC P-256, 10 years, SAN = hostname + node IP) unless ZH_TLS_CERT /
 *   ZH_TLS_KEY are given. Connections are served on short-lived threads that
 *   parse the request and then ask the MAIN thread to execute the API call, so
 *   the API never runs concurrently with DNS.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../include/zh_onion.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>

static SSL_CTX *g_cctx;                 /* client context (verifying) */

int zh_tls_init(void) {
    g_cctx = SSL_CTX_new(TLS_client_method());
    if (!g_cctx) return -1;
    SSL_CTX_set_min_proto_version(g_cctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(g_cctx, SSL_VERIFY_PEER, NULL);
    const char *ca = getenv("ZH_TLS_CA_FILE");
    if (ca && *ca) {
        if (SSL_CTX_load_verify_locations(g_cctx, ca, NULL) != 1) {
            fprintf(stderr, "[ZH] cannot load ZH_TLS_CA_FILE %s\n", ca);
            return -1;
        }
    } else if (SSL_CTX_set_default_verify_paths(g_cctx) != 1) {
        fprintf(stderr, "[ZH] warning: no system CA store found (install ca-certificates); DoT/DoH will fail\n");
    }
    return 0;
}

/* ========================================================================== */
/* Client connections                                                         */
/* ========================================================================== */

typedef struct {
    char    label[200];
    int     fd;
    SSL    *ssl;
    time_t  last;
} tconn_t;

static __thread tconn_t t_conn[ZH_MAX_UP + 1];

static void conn_close(tconn_t *c) {
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); c->ssl = NULL; }
    if (c->fd > 0) close(c->fd);
    c->fd = 0;
    c->label[0] = '\0';
}

static tconn_t *conn_slot(const zh_upstream_t *up) {
    tconn_t *free_s = NULL, *oldest = &t_conn[0];
    for (int i = 0; i < ZH_MAX_UP + 1; i++) {
        if (t_conn[i].fd > 0 && strcmp(t_conn[i].label, up->label) == 0) return &t_conn[i];
        if (t_conn[i].fd <= 0 && !free_s) free_s = &t_conn[i];
        if (t_conn[i].last < oldest->last) oldest = &t_conn[i];
    }
    tconn_t *s = free_s ? free_s : oldest;
    conn_close(s);
    return s;
}

static int resolve(const zh_upstream_t *up, struct sockaddr_storage *ss, socklen_t *sl) {
    if (up->addr.fam) { *sl = zh_addr_to_sa(&up->addr, up->port, ss); return 0; }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    char port[8];
    snprintf(port, sizeof(port), "%u", up->port);
    if (getaddrinfo(up->host, port, &hints, &res) != 0 || !res) return -1;
    memcpy(ss, res->ai_addr, res->ai_addrlen);
    *sl = res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int dial(const struct sockaddr_storage *ss, socklen_t sl, int ms) {
    if (zh_onion_circuits()) {                                /* ZH_ONION_HOPS: this connection leaves through a circuit of mesh peers, and never directly */
        if (ss->ss_family != AF_INET) return -1;
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)ss;
        int cfd = zh_onion_dial(a4->sin_addr.s_addr, ntohs(a4->sin_port)); if (cfd < 0) return -1;
        struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        return cfd;
    }
    int fd = socket(ss->ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (const struct sockaddr *)ss, sl);
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc != 0) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        int r;
        do { r = poll(&p, 1, ms); } while (r < 0 && errno == EINTR);
        int err = 0; socklen_t el = sizeof(err);
        if (r <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) { close(fd); return -1; }
    }
    fcntl(fd, F_SETFL, fl);                                   /* back to blocking, with timeouts */
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int tls_open(tconn_t *c, const zh_upstream_t *up, int ms) {
    struct sockaddr_storage ss; socklen_t sl;
    if (resolve(up, &ss, &sl) != 0) return -1;
    int fd = dial(&ss, sl, ms);
    if (fd < 0) return -1;
    SSL *ssl = SSL_new(g_cctx);
    if (!ssl) { close(fd); return -1; }
    SSL_set_fd(ssl, fd);
    int ok;
    if (up->host[0] && !up->addr.fam) {
        ok = SSL_set_tlsext_host_name(ssl, up->host) && SSL_set1_host(ssl, up->host);
    } else if (up->host[0]) {                                  /* IP literal with an explicit name (#sni) */
        ok = SSL_set_tlsext_host_name(ssl, up->host) && SSL_set1_host(ssl, up->host);
    } else {                                                   /* bare IP: verify against IP SAN */
        char ip[64];
        zh_addr_str(&up->addr, ip, sizeof(ip));
        ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), ip);
    }
    if (!ok || SSL_connect(ssl) != 1) { SSL_free(ssl); close(fd); return -1; }
    c->fd = fd;
    c->ssl = ssl;
    snprintf(c->label, sizeof(c->label), "%s", up->label);
    return 0;
}

static int io_write(tconn_t *c, const uint8_t *b, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        int w = c->ssl ? SSL_write(c->ssl, b + sent, (int)(n - sent))
                       : (int)send(c->fd, b + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0) { if (!c->ssl && (errno == EINTR)) continue; return -1; }
        sent += (size_t)w;
    }
    return 0;
}

static int io_read(tconn_t *c, uint8_t *b, size_t n) {
    int r = c->ssl ? SSL_read(c->ssl, b, (int)n) : (int)recv(c->fd, b, n, 0);
    if (r <= 0 && !c->ssl && errno == EINTR) return io_read(c, b, n);
    return r;
}

static int io_read_exact(tconn_t *c, uint8_t *b, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = io_read(c, b + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

/* DNS over a length-prefixed stream (plain TCP or DoT) */
static int stream_exchange(tconn_t *c, const uint8_t *q, size_t qlen, uint8_t *out, size_t cap) {
    uint8_t frame[2 + 1500];
    if (qlen > 1500) return -1;
    frame[0] = (uint8_t)(qlen >> 8); frame[1] = (uint8_t)qlen;
    memcpy(frame + 2, q, qlen);
    if (io_write(c, frame, qlen + 2) != 0) return -1;
    uint8_t lb[2];
    if (io_read_exact(c, lb, 2) != 0) return -1;
    size_t rl = (size_t)(lb[0] << 8 | lb[1]);
    if (rl < 12 || rl > cap) return -1;
    if (io_read_exact(c, out, rl) != 0) return -1;
    return (int)rl;
}

/* HTTP/1.1 response reader for DoH: status 200, Content-Length or chunked */
static int doh_exchange(tconn_t *c, const zh_upstream_t *up, const uint8_t *q, size_t qlen,
                        uint8_t *out, size_t cap) {
    char host[160];
    if (up->host[0]) snprintf(host, sizeof(host), "%s", up->host);
    else zh_addr_str(&up->addr, host, sizeof(host));
    char hdr[512];
    int hl = snprintf(hdr, sizeof(hdr),
        "POST %s HTTP/1.1\r\nHost: %s\r\nAccept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n",
        up->path[0] ? up->path : "/dns-query", host, qlen);
    uint8_t req[512 + 1500];
    if (hl <= 0 || (size_t)hl + qlen > sizeof(req)) return -1;
    memcpy(req, hdr, (size_t)hl);
    memcpy(req + hl, q, qlen);
    if (io_write(c, req, (size_t)hl + qlen) != 0) return -1;

    static __thread char buf[16384];
    size_t have = 0;
    char *hend = NULL;
    while (!hend) {
        if (have >= sizeof(buf) - 1) return -1;
        int r = io_read(c, (uint8_t *)buf + have, sizeof(buf) - 1 - have);
        if (r <= 0) return -1;
        have += (size_t)r;
        buf[have] = '\0';
        hend = strstr(buf, "\r\n\r\n");
    }
    size_t hlen = (size_t)(hend - buf) + 4;
    if (strncmp(buf, "HTTP/1.1 200", 12) != 0 && strncmp(buf, "HTTP/1.0 200", 12) != 0) return -1;

    long clen = -1;
    int chunked = 0;
    for (char *line = strchr(buf, '\n'); line && line < hend; line = strchr(line + 1, '\n')) {
        const char *l = line + 1;
        if (strncasecmp(l, "content-length:", 15) == 0) clen = strtol(l + 15, NULL, 10);
        else if (strncasecmp(l, "transfer-encoding:", 18) == 0 && strcasestr(l, "chunked")) chunked = 1;
    }
    size_t blen = 0;
    if (!chunked) {
        if (clen < 12 || (size_t)clen > cap) return -1;
        size_t avail = have - hlen;
        if (avail > (size_t)clen) avail = (size_t)clen;
        memcpy(out, buf + hlen, avail);
        blen = avail;
        while (blen < (size_t)clen) {
            int r = io_read(c, out + blen, (size_t)clen - blen);
            if (r <= 0) return -1;
            blen += (size_t)r;
        }
        return (int)blen;
    }
    /* chunked: accumulate the remaining stream, then decode */
    static __thread char body[16384];
    size_t bl = have - hlen;
    if (bl > sizeof(body)) return -1;
    memcpy(body, buf + hlen, bl);
    for (;;) {
        size_t pos = 0;
        blen = 0;
        int complete = 0;
        for (;;) {
            char *nl = memchr(body + pos, '\n', bl - pos);
            if (!nl) break;
            long sz = strtol(body + pos, NULL, 16);
            size_t start = (size_t)(nl - body) + 1;
            if (sz == 0) { complete = 1; break; }
            if (sz < 0 || start + (size_t)sz + 2 > bl) break;
            if (blen + (size_t)sz > cap) return -1;
            memcpy(out + blen, body + start, (size_t)sz);
            blen += (size_t)sz;
            pos = start + (size_t)sz + 2;
        }
        if (complete) return blen >= 12 ? (int)blen : -1;
        if (bl >= sizeof(body)) return -1;
        int r = io_read(c, (uint8_t *)body + bl, sizeof(body) - bl);
        if (r <= 0) return -1;
        bl += (size_t)r;
    }
}

int zh_upstream_exchange(const zh_upstream_t *up, const uint8_t *q, size_t qlen,
                         uint8_t *out, size_t cap, int timeout_ms) {
    if (up->proto == ZH_UP_HDGL) return zh_hdglfwd_exchange(up, q, qlen, out, cap, timeout_ms);
    if (up->proto == ZH_UP_TCP) {
        struct sockaddr_storage ss; socklen_t sl;
        if (resolve(up, &ss, &sl) != 0) return -1;
        tconn_t c; memset(&c, 0, sizeof(c));
        c.fd = dial(&ss, sl, timeout_ms);
        if (c.fd < 0) return -1;
        int n = stream_exchange(&c, q, qlen, out, cap);
        close(c.fd);
        return n;
    }
    if (up->proto != ZH_UP_DOT && up->proto != ZH_UP_DOH) return -1;
    if (!g_cctx) return -1;
    for (int attempt = 0; attempt < 2; attempt++) {              /* 2nd attempt = fresh connection */
        tconn_t *c = conn_slot(up);
        int reused = c->fd > 0 && strcmp(c->label, up->label) == 0;
        if (!reused && tls_open(c, up, timeout_ms) != 0) { conn_close(c); return -1; }
        int n = up->proto == ZH_UP_DOT ? stream_exchange(c, q, qlen, out, cap)
                                       : doh_exchange(c, up, q, qlen, out, cap);
        if (n > 0) { c->last = time(NULL); return n; }
        conn_close(c);
        if (!reused) return -1;
    }
    return -1;
}

/* ========================================================================== */
/* HTTPS admin server                                                         */
/* ========================================================================== */

static SSL_CTX *g_sctx;
static atomic_int g_conns;
#define MAX_TLS_CONNS 32

static int gen_selfsigned(const char *cert_path, const char *key_path) {
    EVP_PKEY *pk = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    if (!pk || !x) return -1;
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), (long)(zh_wall_ms() & 0x7fffffff));
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 3650L * 86400L);
    X509_set_pubkey(x, pk);
    X509_NAME *nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)ZH.hostname, -1, -1, 0);
    X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC, (const unsigned char *)"ZCHG Sinkhole", -1, -1, 0);
    X509_set_issuer_name(x, nm);

    char ip[64] = "";
    if (ZH.self_addr.fam) zh_addr_str(&ZH.self_addr, ip, sizeof(ip));
    char san[300];
    snprintf(san, sizeof(san), "DNS:%s,DNS:localhost,IP:127.0.0.1%s%s", ZH.hostname, ip[0] ? ",IP:" : "", ip);
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, NID_subject_alt_name, san);
    if (ext) { X509_add_ext(x, ext, -1); X509_EXTENSION_free(ext); }
    ext = X509V3_EXT_conf_nid(NULL, &ctx, NID_basic_constraints, "CA:FALSE");
    if (ext) { X509_add_ext(x, ext, -1); X509_EXTENSION_free(ext); }
    if (!X509_sign(x, pk, EVP_sha256())) return -1;

    int kfd = open(key_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    FILE *kf = kfd >= 0 ? fdopen(kfd, "w") : NULL;
    FILE *cf = fopen(cert_path, "w");
    int rc = -1;
    if (kf && cf && PEM_write_PrivateKey(kf, pk, NULL, NULL, 0, NULL, NULL) == 1 && PEM_write_X509(cf, x) == 1) rc = 0;
    if (kf) fclose(kf);
    if (cf) fclose(cf);
    unsigned char md[32]; unsigned int ml = 0;
    if (rc == 0 && X509_digest(x, EVP_sha256(), md, &ml)) {
        char hex[100] = "";
        for (unsigned i = 0; i < ml; i++) sprintf(hex + i * 3, "%02X%s", md[i], i + 1 < ml ? ":" : "");
        fprintf(stderr, "[ZH] generated self-signed admin certificate %s\n[ZH] SHA-256 fingerprint: %s\n", cert_path, hex);
    }
    X509_free(x);
    EVP_PKEY_free(pk);
    return rc;
}

typedef struct { int fd; zh_addr_t peer; } tls_conn_arg_t;

typedef struct {
    char method[8], path[600], token[160];
    char *body; size_t body_len;
    zh_addr_t peer;
    zh_resp_t resp;
    int handled;
} admin_req_t;

static void admin_done(zh_job_t *j) {                     /* runs on the MAIN thread */
    admin_req_t *r = (admin_req_t *)j->ctx;
    r->handled = zh_api_handle(r->method, r->path, r->body, r->body_len, r->token, &r->peer, 1, &r->resp);
}

static const char *status_text(int s) {
    switch (s) {
        case 200: return "OK"; case 204: return "No Content"; case 400: return "Bad Request";
        case 401: return "Unauthorized"; case 403: return "Forbidden"; case 404: return "Not Found";
        case 405: return "Method Not Allowed"; case 413: return "Payload Too Large";
        case 414: return "URI Too Long"; case 429: return "Too Many Requests";
        default: return s >= 500 ? "Internal Server Error" : "OK";
    }
}

static int ssl_write_all(SSL *ssl, const char *b, size_t n) {
    size_t s = 0;
    while (s < n) { int w = SSL_write(ssl, b + s, (int)(n - s)); if (w <= 0) return -1; s += (size_t)w; }
    return 0;
}

static void send_simple(SSL *ssl, int status, const char *msg, int close_it) {
    char b[400];
    int n = snprintf(b, sizeof(b),
        "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n%s",
        status, status_text(status), strlen(msg), close_it ? "close" : "keep-alive", msg);
    ssl_write_all(ssl, b, (size_t)n);
}

static void *conn_thread(void *arg) {
    tls_conn_arg_t a = *(tls_conn_arg_t *)arg;
    free(arg);
    pthread_detach(pthread_self());
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);

    struct timeval tv = { 15, 0 };
    setsockopt(a.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(a.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    SSL *ssl = SSL_new(g_sctx);
    if (!ssl) goto out;
    SSL_set_fd(ssl, a.fd);
    if (SSL_accept(ssl) != 1) goto out;

    static const size_t MAXBODY = 64 * 1024;
    char *buf = (char *)malloc(16384 + MAXBODY);
    if (!buf) goto out;
    size_t have = 0;
    for (int reqn = 0; reqn < 200; reqn++) {
        char *hend = NULL;
        while (!(hend = memmem(buf, have, "\r\n\r\n", 4))) {
            if (have >= 16384) { send_simple(ssl, 414, "{\"ok\":false,\"message\":\"headers too large\"}", 1); goto done; }
            int r = SSL_read(ssl, buf + have, (int)(16384 - have));
            if (r <= 0) goto done;
            have += (size_t)r;
        }
        size_t hlen = (size_t)(hend - buf) + 4;
        buf[hlen - 2] = '\0';                                       /* terminate header block for string ops */

        admin_req_t req;
        memset(&req, 0, sizeof(req));
        req.peer = a.peer;
        char *sp1 = strchr(buf, ' ');
        char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
        if (!sp1 || !sp2 || (size_t)(sp1 - buf) >= sizeof(req.method) || (size_t)(sp2 - sp1 - 1) >= sizeof(req.path)) {
            send_simple(ssl, 400, "{\"ok\":false,\"message\":\"bad request\"}", 1); goto done;
        }
        memcpy(req.method, buf, (size_t)(sp1 - buf));
        memcpy(req.path, sp1 + 1, (size_t)(sp2 - sp1 - 1));

        long clen = 0;
        int want_close = strstr(sp2, "HTTP/1.0") == sp2 + 1;
        for (char *line = strchr(buf, '\n'); line && line < buf + hlen - 2; line = strchr(line + 1, '\n')) {
            const char *l = line + 1;
            if (strncasecmp(l, "content-length:", 15) == 0) clen = strtol(l + 15, NULL, 10);
            else if (strncasecmp(l, "x-zh-token:", 11) == 0 || strncasecmp(l, "authorization:", 14) == 0) {
                const char *v = strchr(l, ':') + 1;
                while (*v == ' ') v++;
                if (strncasecmp(l, "authorization:", 14) == 0) { if (strncasecmp(v, "Bearer ", 7) != 0) continue; v += 7; }
                size_t n = strcspn(v, "\r\n");
                if (n >= sizeof(req.token)) n = sizeof(req.token) - 1;
                memcpy(req.token, v, n);
                req.token[n] = '\0';
            } else if (strncasecmp(l, "connection:", 11) == 0 && strcasestr(l, "close")) want_close = 1;
        }
        if (clen < 0 || (size_t)clen > MAXBODY) { send_simple(ssl, 413, "{\"ok\":false,\"message\":\"body too large\"}", 1); goto done; }
        while (have < hlen + (size_t)clen) {
            int r = SSL_read(ssl, buf + have, (int)(16384 + MAXBODY - have));
            if (r <= 0) goto done;
            have += (size_t)r;
        }
        buf[hlen - 2] = '\r';
        req.body = buf + hlen;
        req.body_len = (size_t)clen;

        zh_job_t *j = (zh_job_t *)calloc(1, sizeof(*j));
        if (!j) goto done;
        j->done = admin_done;
        j->ctx = &req;
        zh_worker_call_main(j);
        free(j);

        if (!req.handled) { req.resp.status = 404; req.resp.ctype = "application/json"; req.resp.body = strdup("{\"ok\":false,\"message\":\"not found\"}"); req.resp.len = strlen(req.resp.body); req.resp.static_body = 0; }
        char head[700];
        int hn = snprintf(head, sizeof(head),
            "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
            "Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\n"
            "Strict-Transport-Security: max-age=31536000\r\nConnection: %s\r\n\r\n",
            req.resp.status, status_text(req.resp.status), req.resp.ctype ? req.resp.ctype : "application/json",
            req.resp.len, want_close ? "close" : "keep-alive");
        int wr = ssl_write_all(ssl, head, (size_t)hn);
        if (wr == 0 && req.resp.len && strcmp(req.method, "HEAD") != 0) wr = ssl_write_all(ssl, req.resp.body, req.resp.len);
        if (!req.resp.static_body) free(req.resp.body);
        if (wr != 0 || want_close) goto done;

        size_t used = hlen + (size_t)clen;                          /* keep pipelined bytes */
        memmove(buf, buf + used, have - used);
        have -= used;
    }
done:
    free(buf);
out:
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    close(a.fd);
    atomic_fetch_sub(&g_conns, 1);
    return NULL;
}

static void *accept_thread(void *arg) {
    int lfd = (int)(intptr_t)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        int fd = accept(lfd, (struct sockaddr *)&ss, &sl);
        if (fd < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; usleep(100000); continue; }
        if (atomic_load(&g_conns) >= MAX_TLS_CONNS) { close(fd); continue; }
        tls_conn_arg_t *a = (tls_conn_arg_t *)malloc(sizeof(*a));
        if (!a) { close(fd); continue; }
        a->fd = fd;
        zh_addr_from_sa((struct sockaddr *)&ss, &a->peer);
        atomic_fetch_add(&g_conns, 1);
        pthread_t t;
        if (pthread_create(&t, NULL, conn_thread, a) != 0) { atomic_fetch_sub(&g_conns, 1); close(fd); free(a); }
    }
    return NULL;
}

int zh_admin_tls_start(void) {
    if (ZH.admin_tls_port <= 0) return 0;
    char cert[300], key[300];
    if (ZH.tls_cert[0] && ZH.tls_key[0]) {
        snprintf(cert, sizeof(cert), "%s", ZH.tls_cert);
        snprintf(key, sizeof(key), "%s", ZH.tls_key);
    } else {
        char dir[300];
        snprintf(dir, sizeof(dir), "%s/tls", ZH.data_dir);
        zh_mkdir_p(dir);
        snprintf(cert, sizeof(cert), "%s/cert.pem", dir);
        snprintf(key, sizeof(key), "%s/key.pem", dir);
        if (access(cert, R_OK) != 0 || access(key, R_OK) != 0) {
            if (gen_selfsigned(cert, key) != 0) { fprintf(stderr, "[ZH] cannot generate admin certificate\n"); return -1; }
        }
    }
    g_sctx = SSL_CTX_new(TLS_server_method());
    if (!g_sctx) return -1;
    SSL_CTX_set_min_proto_version(g_sctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(g_sctx, cert) != 1 || SSL_CTX_use_PrivateKey_file(g_sctx, key, SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "[ZH] cannot load admin certificate/key (%s, %s)\n", cert, key);
        return -1;
    }

    const char *bind_env = getenv("LN_BIND");
    int lfd = -1;
    int port = ZH.admin_tls_port;
    if (!bind_env || !*bind_env) {                               /* dual-stack by default */
        lfd = socket(AF_INET6, SOCK_STREAM, 0);
        if (lfd >= 0) {
            int off = 0, one = 1;
            setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            struct sockaddr_in6 a6 = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_addr = IN6ADDR_ANY_INIT };
            if (bind(lfd, (struct sockaddr *)&a6, sizeof(a6)) != 0) { close(lfd); lfd = -1; }
        }
    }
    if (lfd < 0) {
        zh_addr_t ba;
        if (bind_env && *bind_env) { if (zh_addr_parse(bind_env, &ba) != 0) { fprintf(stderr, "[ZH] bad LN_BIND\n"); return -1; } }
        else { memset(&ba, 0, sizeof(ba)); ba.fam = 4; }
        struct sockaddr_storage ss;
        socklen_t sl = zh_addr_to_sa(&ba, (uint16_t)port, &ss);
        lfd = socket(ss.ss_family, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (lfd < 0 || bind(lfd, (struct sockaddr *)&ss, sl) != 0) {
            fprintf(stderr, "[ZH] cannot bind HTTPS admin port %d: %s\n", port, strerror(errno));
            if (lfd >= 0) close(lfd);
            return -1;
        }
    }
    if (listen(lfd, 64) != 0) { close(lfd); return -1; }
    pthread_t t;
    if (pthread_create(&t, NULL, accept_thread, (void *)(intptr_t)lfd) != 0) { close(lfd); return -1; }
    pthread_detach(t);
    fprintf(stderr, "[ZH] HTTPS admin listening on port %d\n", port);
    return 0;
}
