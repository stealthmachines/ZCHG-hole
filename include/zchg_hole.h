/*
 * zchg_hole.h - ZCHG Sinkhole: DNS sinkhole / ad-blocking resolver on top of
 * the ZCHG v0.6 pure-C daemon.
 *
 * Replaces the Pi-hole stack piece by piece:
 *   pihole-FTL (dnsmasq fork)   -> zh_dns.c      (UDP/TCP resolver, cache, forwarder)
 *   gravity.db (SQLite)         -> zh_lists.c    (strand-sharded hash sets, flat files)
 *   lighttpd + PHP admin        -> zh_api.c      (JSON API + dashboard on the ZCHG HTTP front door)
 *   FTL query DB / long-term    -> zh_stats.c    (ring log, counters, 24h history)
 *   gravity-sync / Orbital Sync -> zh_sync.c     (HMAC-signed list sync over ZCHG frames)
 *   pihole updateGravity        -> scripts/zchg-gravity
 *
 * Single-threaded; everything runs inside the ZCHG select() loop.
 */

#ifndef ZCHG_HOLE_H
#define ZCHG_HOLE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <sys/select.h>
#include <sys/types.h>

#include "zchg_core.h"

#define ZH_VERSION        "0.1.0"
#define ZH_MAX_UP         8
#define ZH_MAX_ACL        16
#define ZH_NAME_MAX       254          /* dotted name (<=253) + NUL */
#define ZH_COMMENT_MAX    64

/* ---- Query outcome (also written to the query log) ---------------------- */
enum {
    ZH_ST_UNKNOWN   = 0,
    ZH_ST_FORWARDED = 1,
    ZH_ST_CACHED    = 2,
    ZH_ST_GRAVITY   = 3,   /* blocked by a downloaded list */
    ZH_ST_DENYLIST  = 4,   /* blocked by a custom deny entry */
    ZH_ST_CNAME     = 5,   /* blocked because a CNAME target is blocked */
    ZH_ST_LOCAL     = 6,   /* answered from local.hosts */
    ZH_ST_FAILED    = 7,   /* upstream timeout / SERVFAIL */
    ZH_ST_REFUSED   = 8,   /* ACL / rate limit */
    ZH_ST_SPECIAL   = 9,   /* bogus-priv, non-FQDN, DoH canary */
    ZH_ST_MAX       = 10
};
#define ZH_ST_IS_BLOCKED(s) ((s) == ZH_ST_GRAVITY || (s) == ZH_ST_DENYLIST || (s) == ZH_ST_CNAME)

enum { ZH_BLOCK_NULL = 0, ZH_BLOCK_NXDOMAIN = 1, ZH_BLOCK_IP = 2 };

/* classification bit flags returned by zh_classify() */
#define ZH_F_ALLOW  1u
#define ZH_F_DENY   2u
#define ZH_F_GRAV   4u

/* ---- Growable string builder ------------------------------------------- */
typedef struct { char *p; size_t len, cap; int oom; } zh_sb_t;
void zh_sb_init(zh_sb_t *sb);
void zh_sb_free(zh_sb_t *sb);
void zh_sb_printf(zh_sb_t *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void zh_sb_json_str(zh_sb_t *sb, const char *s);     /* writes a quoted, escaped JSON string */

/* ---- Strand-sharded 64-bit hash set (phi-tau) --------------------------- */
typedef struct { uint64_t *slots; size_t cap, count; } zh_shard_t;
typedef struct { zh_shard_t sh[ZCHG_STRAND_COUNT]; size_t total; } zh_set_t;
void   zh_set_init(zh_set_t *s);
void   zh_set_free(zh_set_t *s);
int    zh_set_add(zh_set_t *s, const char *name, size_t len);   /* 1 = added, 0 = dup, -1 = oom */
int    zh_set_has(const zh_set_t *s, const char *name, size_t len);

/* ---- Custom (user managed) allow / deny lists --------------------------- */
typedef struct {
    char     domain[ZH_NAME_MAX];
    uint8_t  wildcard;       /* 1 = domain and all subdomains, 0 = exact only */
    uint8_t  deleted;        /* tombstone (kept so deletes propagate to peers) */
    uint64_t mtime_ms;       /* wall clock, last-writer-wins for sync */
    char     comment[ZH_COMMENT_MAX];
} zh_entry_t;
typedef struct { zh_entry_t *v; size_t n, cap; } zh_list_t;

enum { ZH_LIST_DENY = 0, ZH_LIST_ALLOW = 1 };

/* ---- Runtime configuration / shared state ------------------------------ */
typedef struct {
    zchg_transport_server_t *srv;

    char     data_dir[200];
    char     hostname[64];          /* resolves to this node, default zchg.hole */
    uint32_t bind_ip;               /* network order */
    uint16_t dns_port;

    int      up_count;
    uint32_t up_ip[ZH_MAX_UP];      /* network order */
    uint16_t up_port[ZH_MAX_UP];    /* host order */
    double   up_ema[ZH_MAX_UP];     /* RTT EMA (ms) -- reuses zchg_ema_update() */
    uint64_t up_sent[ZH_MAX_UP], up_ok[ZH_MAX_UP], up_fail[ZH_MAX_UP];

    int      block_mode;
    uint32_t block_ip4;             /* network order, ZH_BLOCK_IP only */
    int      privacy;               /* 0 full, 1 hide client, 2 hide domain, 3 no log */
    int      rate_limit;            /* queries / 60 s / client, 0 = off */
    int      open_resolver;         /* 1 = no ACL */
    struct { uint32_t net, mask; } acl[ZH_MAX_ACL];   /* host order */
    int      acl_count;

    size_t   cache_entries;
    uint32_t cache_min_ttl, cache_max_ttl;

    char     admin_token[80];
    int      blocking_enabled;
    time_t   blocking_disabled_until;   /* 0 = until re-enabled manually */

    /* gravity */
    size_t   grav_count;
    time_t   grav_loaded_at;
    int      grav_updating;
    int      grav_interval_h;
    char     grav_script[256];

    /* query log */
    int      qlog_disk;

    /* cluster */
    int      sync_interval;
    uint16_t peer_port;
    uint32_t peers[ZCHG_MAX_PEERS];     /* network order */
    int      peer_count;
    time_t   sync_last_push;
    uint64_t sync_pushed, sync_applied;
} zh_t;

extern zh_t ZH;

/* ---- util ---------------------------------------------------------------- */
uint64_t zh_now_ms(void);               /* monotonic */
uint64_t zh_wall_ms(void);
void     zh_rand(void *buf, size_t n);
uint16_t zh_rand16(void);
int      zh_parse_cidr(const char *s, uint32_t *net_host, uint32_t *mask_host);
int      zh_parse_hostport(const char *s, uint32_t *ip_net, uint16_t *port_host, uint16_t defport);
int      zh_mkdir_p(const char *path);
int      zh_ct_eq(const char *a, const char *b);   /* constant-time string compare */
int      zh_valid_domain(const char *s);
int      zh_norm_domain(const char *in, char *out, size_t cap, int *wildcard);

/* ---- lists / local data ------------------------------------------------- */
int      zh_lists_init(void);
int      zh_reload_local(void);                 /* local.hosts + forward.conf */
int      zh_gravity_reload(void);
uint32_t zh_classify(const char *name, size_t len);
int      zh_custom_add(int list, const char *domain, int wildcard, const char *comment,
                       uint64_t mtime_ms, int deleted, int from_peer);
int      zh_custom_remove(int list, const char *domain);
const zh_list_t *zh_custom_get(int list);
int      zh_local_lookup(const char *name, uint32_t *ip_net);
int      zh_local_ptr(uint32_t ip_net, char *out, size_t cap);
int      zh_forward_rule(const char *name, uint32_t *ip_net, uint16_t *port_host);
size_t   zh_local_count(void);
size_t   zh_forward_rule_count(void);

/* ---- dns ------------------------------------------------------------------ */
int      zh_dns_init(void);
void     zh_dns_fill_fds(fd_set *rd, int *maxfd);
void     zh_dns_service(fd_set *rd);
void     zh_dns_tick(uint64_t now_ms);
void     zh_cache_flush(void);
void     zh_cache_stats(size_t *entries, size_t *capacity, uint64_t *hits, uint64_t *misses);

/* ---- stats / log ---------------------------------------------------------- */
#define ZH_QLOG_SIZE   4096
#define ZH_HIST_SLOTS  144                  /* 24 h of 10-minute buckets */
#define ZH_QT_SLOTS    12

typedef struct {
    uint64_t seq;
    uint64_t ts_ms;                         /* wall clock */
    uint32_t client;                        /* network order, 0 if hidden */
    uint16_t qtype;
    uint8_t  status;
    uint8_t  upstream;                      /* 255 = none */
    uint32_t latency_ms;
    char     domain[160];
} zh_logent_t;

typedef struct {
    uint64_t total, blocked, cached, forwarded, failed, local, refused, rate_limited, special;
    uint64_t by_status[ZH_ST_MAX];
    uint64_t qtype[ZH_QT_SLOTS];
} zh_counters_t;
extern zh_counters_t ZS;
extern const char *const ZH_QT_NAMES[ZH_QT_SLOTS];
extern const char *const ZH_ST_NAMES[ZH_ST_MAX];

void   zh_stats_init(void);
void   zh_stats_record(uint32_t client_net, uint16_t qtype, int status, const char *domain,
                       uint32_t latency_ms, int upstream);
void   zh_stats_tick(void);
size_t zh_log_count(void);
const zh_logent_t *zh_log_get(size_t newest_first_index);
size_t zh_unique_clients(void);
int    zh_hist_get(size_t i, uint64_t *epoch10, uint32_t *total, uint32_t *blocked, uint32_t *cached);

enum { ZH_TOP_DOMAINS = 0, ZH_TOP_BLOCKED = 1, ZH_TOP_CLIENTS = 2 };
typedef struct { char key[ZH_NAME_MAX]; uint64_t count; } zh_top_item_t;
size_t zh_top(int kind, zh_top_item_t *out, size_t n);

/* ---- cluster sync ------------------------------------------------------- */
int    zh_sync_init(void);
void   zh_sync_tick(time_t now);
void   zh_sync_mark_dirty(void);
void   zh_sync_push_now(void);
int    zh_sync_apply(const uint8_t *payload, size_t len);

/* ---- http api ----------------------------------------------------------- */
typedef struct { int status; const char *ctype; char *body; size_t len; int static_body; } zh_resp_t;
int    zh_api_handle(const char *method, const char *path, const char *body, size_t body_len,
                     const char *token, uint32_t peer_ip_net, zh_resp_t *resp);

/* ---- lifecycle (called from zchg_main.c / zchg_http.c) ------------------- */
int    zh_init(zchg_transport_server_t *srv);
void   zh_fill_fds(fd_set *rd, int *maxfd);
void   zh_service(fd_set *rd);
void   zh_tick(void);
void   zh_request_reload(void);          /* async-signal-safe */
void   zh_drop_privileges(void);
int    zh_blocking_active(void);
void   zh_gravity_update_start(void);
void   zh_gravity_tick(time_t now);
int    zh_server_handle_sync_frame(const zchg_frame_t *frame);

#endif /* ZCHG_HOLE_H */
