/*
 * zchg_hole.h - ZCHG Sinkhole: DNS sinkhole / ad-blocking resolver + DHCP on top
 * of the ZCHG v0.6 pure-C daemon.
 *
 *   pihole-FTL (dnsmasq)        -> zh_dns.c      resolver, cache, async forwarder (UDP/TCP/DoT/DoH, IPv4+IPv6)
 *   gravity.db                  -> zh_lists.c    strand-sharded hash sets, regex, per-group policy
 *   dnsmasq DHCP                -> zh_dhcp.c     DHCPv4 server, leases, static reservations
 *   lighttpd + PHP              -> zh_api.c, zh_tls.c   JSON API + dashboard, HTTPS with auto certificate
 *   FTL database                -> zh_stats.c    ring log, replay on restart, hourly long-term history
 *   gravity-sync                -> zh_sync.c     HMAC-signed list sync over ZCHG frames
 *   (new) worker threads        -> zh_worker.c   blocking work (TCP/TLS upstreams, list parsing) off the DNS thread
 *
 * The DNS/DHCP/API state is owned by ONE thread (the ZCHG select loop). Worker
 * threads only run self-contained jobs and hand results back through a queue.
 */

#ifndef ZCHG_HOLE_H
#define ZCHG_HOLE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "zchg_core.h"

#define ZH_VERSION        "0.4.0"
#define ZH_MAX_UP         8
#define ZH_MAX_ACL        32
#define ZH_NAME_MAX       254          /* dotted name (<=253) + NUL */
#define ZH_COMMENT_MAX    64
#define ZH_MAX_GROUPS     8
#define ZH_MAX_CLIENT_RULES 64
#define ZH_MAX_REGEX      256

/* ---- Query outcome (also written to the query log) ---------------------- */
enum {
    ZH_ST_UNKNOWN   = 0,
    ZH_ST_FORWARDED = 1,
    ZH_ST_CACHED    = 2,
    ZH_ST_GRAVITY   = 3,   /* blocked by a downloaded list */
    ZH_ST_DENYLIST  = 4,   /* blocked by a custom deny entry (exact/wildcard/regex) */
    ZH_ST_CNAME     = 5,   /* blocked because a CNAME target is blocked */
    ZH_ST_LOCAL     = 6,   /* answered from local.hosts / DHCP leases */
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

/* ---- Addresses (IPv4 + IPv6) ------------------------------------------- */
typedef struct { uint8_t fam; uint8_t b[16]; } zh_addr_t;     /* fam: 0 unset, 4, 6; IPv4 in b[0..3] */
typedef struct { zh_addr_t net; uint8_t bits; } zh_cidr_t;

int       zh_addr_parse(const char *s, zh_addr_t *a);                    /* 0 ok */
void      zh_addr_str(const zh_addr_t *a, char *buf, size_t cap);
void      zh_addr_from_sa(const struct sockaddr *sa, zh_addr_t *a);
socklen_t zh_addr_to_sa(const zh_addr_t *a, uint16_t port_host, struct sockaddr_storage *ss);
int       zh_addr_eq(const zh_addr_t *a, const zh_addr_t *b);
int       zh_addr_is_loopback(const zh_addr_t *a);
void      zh_addr_mask(const zh_addr_t *a, int bits, zh_addr_t *out);
int       zh_cidr_parse(const char *s, zh_cidr_t *c);                    /* "10.0.0.0/8", "fe80::/10", "1.2.3.4" */
int       zh_cidr_match(const zh_cidr_t *c, const zh_addr_t *a);
int       zh_hostport_parse(const char *s, zh_addr_t *a, uint16_t *port, uint16_t defport);   /* v4[:p] | [v6]:p | v6 */
uint32_t  zh_addr_hash(const zh_addr_t *a);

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
enum { ZH_K_EXACT = 0, ZH_K_WILDCARD = 1, ZH_K_REGEX = 2 };
typedef struct {
    char     domain[ZH_NAME_MAX];   /* domain, or POSIX ERE pattern for ZH_K_REGEX */
    uint8_t  kind;
    uint8_t  deleted;               /* tombstone (kept so deletes propagate to peers) */
    uint8_t  groups;                /* bit i = applies to group i; 0xFF = all */
    uint64_t mtime_ms;              /* wall clock, last-writer-wins for sync */
    char     comment[ZH_COMMENT_MAX];
} zh_entry_t;
typedef struct { zh_entry_t *v; size_t n, cap; } zh_list_t;
enum { ZH_LIST_DENY = 0, ZH_LIST_ALLOW = 1 };

/* ---- Groups / clients ----------------------------------------------------- */
typedef struct { uint8_t used, blocking, gravity; char name[32]; } zh_group_t;
typedef struct { zh_cidr_t net; uint8_t group; } zh_client_rule_t;

/* ---- Upstream resolvers ----------------------------------------------------- */
enum { ZH_UP_UDP = 0, ZH_UP_TCP = 1, ZH_UP_DOT = 2, ZH_UP_DOH = 3, ZH_UP_HDGL = 4 };
typedef struct {
    int       proto;
    zh_addr_t addr;                 /* fam 0 => resolve `host` in the worker */
    uint16_t  port;
    char      host[128];            /* SNI / certificate name / name to resolve */
    char      path[128];            /* DoH path */
    char      label[200];           /* as configured, for display */
    int       authenticated;        /* TLS-verified channel: its AD bit may be trusted */
    double    ema;                  /* RTT EMA ms (zchg_ema_update) */
    uint64_t  sent, ok, fail;
} zh_upstream_t;
int zh_upstream_parse(const char *spec, zh_upstream_t *up);

/* ---- Worker threads -------------------------------------------------------- */
typedef struct zh_job zh_job_t;
struct zh_job {
    zh_job_t *next;
    void (*run)(zh_job_t *);        /* worker thread (may be NULL) */
    void (*done)(zh_job_t *);       /* MAIN thread; owns cleanup of ctx */
    void *ctx;
    /* upstream-query payload */
    zh_upstream_t up;
    uint8_t   in[1500]; size_t in_len;
    uint8_t   out[4096]; int out_len;     /* out_len <= 0: failure */
    uint32_t  slot, gen;
    uint64_t  deadline_ms;              /* 0 = none; past it the worker skips run (out_len = -1) */
    /* main-thread rendezvous (HTTPS admin) */
    int wait, finished;
    pthread_mutex_t wm; pthread_cond_t wc;
};
int       zh_worker_init(int nthreads);
int       zh_worker_submit(zh_job_t *j);        /* takes ownership; 0 ok, -1 queue full */
void      zh_worker_call_main(zh_job_t *j);     /* blocks the CALLING (non-main) thread until main ran j->done */
int       zh_worker_efd(void);
extern __thread uint64_t zh_job_deadline_ms;   /* worker thread: deadline of the job now running, 0 = none */
void      zh_worker_service(void);              /* main thread: run completed jobs */

/* ---- TLS (DoT/DoH client, HTTPS admin server) -------------------------------- */
int  zh_tls_init(void);
int  zh_upstream_exchange(const zh_upstream_t *up, const uint8_t *q, size_t qlen,
                          uint8_t *out, size_t cap, int timeout_ms);   /* TCP/DoT/DoH, blocking */
int  zh_admin_tls_start(void);

/* ---- HDGL-carried DNS forwarding between cluster nodes (zh_hdglfwd.c) --------
 * A ZH_UP_HDGL upstream ("hdgl://peer-ip") hands the raw DNS query to a sibling
 * cluster node as an HMAC+CH-0 authenticated zchg_FRAME_DNSFWD frame instead of
 * speaking UDP/DoT/DoH to it directly; the sibling resolves it (over its own
 * real upstreams or iteratively) and the answer comes back the same way. Blocks
 * the calling worker thread, same contract as zh_upstream_exchange(). */
int  zh_hdglfwd_exchange(const zh_upstream_t *up, const uint8_t *q, size_t qlen,
                         uint8_t *out, size_t cap, int timeout_ms);
int  zh_hdglfwd_handle_frame(const zchg_frame_t *frame);   /* dispatch target for zchg_FRAME_DNSFWD */
int  zh_hdglfwd_pending(void);                              /* forwarded queries still waiting for their answer (a NAT'd node keeps polling while any is) */
int  zh_tunnel_outbox_put(uint32_t ip, zchg_frame_t *f);   /* queue a signed frame for a peer behind NAT: it rides that peer's next POLL answer */

/* ---- Runtime configuration / shared state ------------------------------ */
typedef struct {
    zchg_transport_server_t *srv;

    char     data_dir[200];
    char     hostname[64];          /* resolves to this node, default zchg.hole */
    char     domain[64];            /* local domain for DHCP hostnames, default lan */
    char     dns_bind4[64], dns_bind6[64];   /* "" = off */
    uint16_t dns_port;
    zh_addr_t self_addr;            /* this node's LAN address (LN_LOCAL_NODE) */

    int      up_count;
    zh_upstream_t up[ZH_MAX_UP];
    int      iter_mode;             /* 1 = resolve from root hints (zh_iter.c) instead of/before forwarding;
                                      * auto-on when ZH_UPSTREAMS is empty unless ZH_ITERATIVE overrides it */
    int      dnssec_enabled;        /* ZH_DNSSEC=1: validate locally (zh_dnssec.c) for iterative queries whose
                                      * client set the DO bit and not CD; ignored when iter_mode is off, since
                                      * a plain forwarder only ever has the upstream's unverifiable AD bit */
    int      hdgl_upstream_accept;  /* ZH_HDGL_UPSTREAM=1: answer inbound DNSFWD requests from cluster peers
                                      * (resolve on their behalf over this node's own real upstreams/iterative
                                      * resolution) - see zh_hdglfwd.c. Off by default, same stance as ZH_TUNNEL. */

    int      block_mode;
    uint32_t block_ip4;             /* network order, ZH_BLOCK_IP only */
    int      block_ip6_set; uint8_t block_ip6[16];
    int      privacy;               /* 0 full, 1 hide client, 2 hide domain, 3 no log */
    int      rate_limit;            /* queries / 60 s / client, 0 = off */
    int      open_resolver;
    zh_cidr_t acl[ZH_MAX_ACL];
    int      acl_count;

    size_t   cache_entries;
    uint32_t cache_min_ttl, cache_max_ttl;

    char     admin_token[80];
    int      admin_plain;           /* 0 off, 1 any client, 2 loopback only (default) */
    int      admin_tls_port;        /* 0 = off */
    char     tls_cert[260], tls_key[260];
    int      blocking_enabled;
    time_t   blocking_disabled_until;

    size_t   grav_count;
    time_t   grav_loaded_at;
    int      grav_updating, grav_reloading;
    int      grav_interval_h;
    char     grav_script[256];

    int      qlog_disk;

    int      sync_interval;
    uint16_t peer_port;
    uint32_t peers[ZCHG_MAX_PEERS];     /* network order */
    int      peer_count;
    time_t   sync_last_push;
    uint64_t sync_pushed, sync_applied;

    time_t   started_at;
} zh_t;
extern zh_t ZH;

/* ---- util ---------------------------------------------------------------- */
uint64_t zh_now_ms(void);
uint64_t zh_wall_ms(void);
void     zh_rand(void *buf, size_t n);
uint16_t zh_rand16(void);
int      zh_mkdir_p(const char *path);
int      zh_ct_eq(const char *a, const char *b);
int      zh_valid_domain(const char *s);
int      zh_norm_domain(const char *in, char *out, size_t cap, int *wildcard);
int      zh_parse_mac(const char *s, uint8_t mac[6]);
void     zh_mac_str(const uint8_t mac[6], char out[18]);
void     zh_hex_str(const uint8_t *buf, size_t len, char *out, size_t cap);
int      zh_parse_hex(const char *s, uint8_t *out, size_t out_cap, size_t *out_len);

/* ---- lists / local data / groups ---------------------------------------- */
int      zh_lists_init(void);
int      zh_reload_local(void);                 /* local.hosts + forward.conf + groups.conf */
int      zh_gravity_reload(void);               /* synchronous (startup) */
void     zh_gravity_reload_async(void);         /* parse on a worker, swap on the main thread */
uint32_t zh_classify(const char *name, size_t len, int group);
int      zh_custom_add(int list, const char *domain, int kind, uint8_t groups, const char *comment,
                       uint64_t mtime_ms, int deleted, int from_peer);
int      zh_custom_remove(int list, const char *domain);
const zh_list_t *zh_custom_get(int list);
size_t   zh_regex_count(void);

int      zh_local_query(const char *name, int qtype, zh_addr_t *out);   /* -1 no such name, 0 name but no such type, 1 found */
int      zh_local_ptr(const zh_addr_t *a, char *out, size_t cap);
int      zh_forward_rule(const char *name, zh_addr_t *a, uint16_t *port);
size_t   zh_local_count(void);
int      zh_local_entry(size_t i, char *name, size_t ncap, zh_addr_t *a);
int      zh_local_set(const char *name, const char *ip);                  /* add or replace, persists */
int      zh_local_unset(const char *name);
size_t   zh_forward_rule_count(void);

const zh_group_t *zh_group_get(int id);
int      zh_group_set(int id, const char *name, int blocking, int gravity);   /* id < 0: allocate */
int      zh_group_delete(int id);
int      zh_client_set(const char *cidr, int group);
int      zh_client_delete(const char *cidr);
size_t   zh_client_count(void);
const zh_client_rule_t *zh_client_get(size_t i);
int      zh_group_of(const zh_addr_t *client);
uint8_t  zh_groups_parse(const char *csv);        /* "all" | "0,2,3" -> mask; 0 on error */

/* ---- dns ------------------------------------------------------------------ */
int      zh_dns_init(void);
void     zh_dns_fill_fds(fd_set *rd, int *maxfd);
void     zh_dns_service(fd_set *rd);
void     zh_dns_tick(uint64_t now_ms);
void     zh_cache_flush(void);
void     zh_cache_stats(size_t *entries, size_t *capacity, uint64_t *hits, uint64_t *misses);

/* ---- cluster-aware pool partitioning (zh_cluster.c) ------------------------
 * Shared by zh_dhcp.c and zh_dhcp6.c: every DHCP-capable member configures
 * the SAME pool identically (ZH_DHCP_RANGE / ZH_DHCP6_RANGE - same
 * convention as ZH_PEERS/ZH_UPSTREAMS), so each node independently derives
 * the SAME partition of it from locally-known state (ZH.peers[] + the
 * lattice's own is_healthy flags, already updated by gossip eviction) with
 * no new wire protocol or handshake. All currently-healthy members (self
 * included) are sorted by address and the range is cut into that many
 * contiguous, near-equal slices; a dead member's slice folds into the
 * survivors on the next recompute and comes back when it's healthy again -
 * "takeover" falls out of recomputing the same deterministic partition over
 * a smaller member set, rather than being a separate protocol. Works over a
 * 64-bit range so the one implementation serves both DHCPv4's 32-bit host
 * range and DHCPv6's (narrower, configured) interface-identifier range. ---- */
int      zh_peer_is_healthy(uint32_t ip_net);     /* reads ZH.srv->lattice.peers[].is_healthy */
void     zh_cluster_slice(uint64_t range_start, uint64_t range_end,
                          uint64_t *out_slice_start, uint64_t *out_slice_end, int *out_member_count);

/* ---- dhcp ------------------------------------------------------------------
 * Lease state (both v4 and v6) replicates cluster-wide over the same
 * HMAC-signed sync channel custom lists already use (zh_sync.c): every
 * mutation bumps mtime_ms and marks the sync dirty-flag; merge is
 * last-writer-wins by mtime_ms, and a release/expiry is a tombstone
 * (deleted=1, bumped mtime) so it propagates instead of being resurrected
 * by a peer's older copy - see zh_custom_add()'s identical pattern in
 * zh_lists.c. This is what makes DHCP failover real: a node that picks up a
 * peer's folded slice already has every lease that peer had handed out,
 * not just the bare address range. */
typedef struct {
    uint8_t  mac[6];
    uint32_t ip;                    /* network order */
    time_t   expires;               /* 0 = static reservation, never expires */
    char     host[64];
    uint8_t  is_static, state;      /* state: 1 offered, 2 leased, 3 declined */
    uint64_t mtime_ms;
    uint8_t  deleted;                /* tombstone - see above */
} zh_lease_t;
int      zh_dhcp_init(void);
void     zh_dhcp_fill_fds(fd_set *rd, int *maxfd);
void     zh_dhcp_service(fd_set *rd);
void     zh_dhcp_tick(time_t now);
/* Merge one lease record, local or from a peer (from_peer=1: last-writer-wins
 * by mtime_ms, never marks sync dirty - that's what started this push). */
int      zh_dhcp_lease_merge(const uint8_t mac[6], uint32_t ip, time_t expires, int state,
                             int is_static, const char *host, uint64_t mtime_ms, int deleted, int from_peer);
size_t   zh_dhcp_lease_raw_count(void);               /* includes tombstones - for sync push */
const zh_lease_t *zh_dhcp_lease_raw_get(size_t i);

/* ---- dhcpv6 (zh_dhcp6.c) - mirrors zh_dhcp.c: stateful IA_NA leases, same
 * cluster-slice/failover model and replication, static reservations by DUID.
 * Client identity is (DUID, IAID) - DHCPv6 has no MAC to key off. --------- */
#define ZH_DUID_MAX 20
typedef struct {
    uint8_t  duid[ZH_DUID_MAX]; uint8_t duid_len;
    uint32_t iaid;
    uint8_t  ip[16];                 /* network order */
    time_t   expires;
    char     host[64];
    uint8_t  is_static, state;
    uint64_t mtime_ms;
    uint8_t  deleted;
} zh_lease6_t;
int      zh_dhcp6_init(void);
void     zh_dhcp6_fill_fds(fd_set *rd, int *maxfd);
void     zh_dhcp6_service(fd_set *rd);
void     zh_dhcp6_tick(time_t now);
int      zh_dhcp6_enabled(void);
int      zh_dhcp6_lookup_name(const char *name, uint8_t out_ip[16]);
int      zh_dhcp6_lookup_ptr(const uint8_t ip[16], char *out, size_t cap);
size_t   zh_dhcp6_lease_count(void);
const zh_lease6_t *zh_dhcp6_lease_get(size_t i);
int      zh_dhcp6_static_set(const char *duid_hex, uint32_t iaid, const char *ip, const char *host);
int      zh_dhcp6_static_delete(const char *duid_hex, uint32_t iaid);
void     zh_dhcp6_info(zh_sb_t *sb);
int      zh_dhcp6_lease_merge(const uint8_t *duid, uint8_t duid_len, uint32_t iaid, const uint8_t ip[16],
                              time_t expires, int state, int is_static, const char *host,
                              uint64_t mtime_ms, int deleted, int from_peer);
size_t   zh_dhcp6_lease_raw_count(void);
const zh_lease6_t *zh_dhcp6_lease_raw_get(size_t i);

/* ---- mDNS peer discovery (Phase 3) - see zh_mdns.c for the full scope and
 * authentication note; failing to bind :5353 is never fatal (ZH_PEERS
 * keeps working), so zh_mdns_init()'s return is advisory only. ------------ */
int      zh_mdns_init(void);
void     zh_mdns_fill_fds(fd_set *rd, int *maxfd);
void     zh_mdns_service(fd_set *rd);
void     zh_mdns_tick(uint64_t now_ms);

/* ---- TCP tunnel over the cluster channel (Phase 6a) - see zh_tunnel.c --- */
int      zh_tunnel_init(void);
void     zh_tunnel_fill_fds(fd_set *rd, int *maxfd);
void     zh_tunnel_service(fd_set *rd);
void     zh_tunnel_tick(time_t now);
void     zh_tunnel_reap_bad_fds(void);
int      zh_tunnel_handle_frame(const zchg_frame_t *frame);
/* Peers behind NAT (ZH_TUNNEL_NAT_PEERS): never dialled; their frames are
 * accepted from whatever address their own dial arrives from (the frame's
 * HMAC still has to verify), and what we have for them rides back in the
 * answers to their POLL requests. */
#define  ZH_TUNNEL_REPLY_MAX (64u << 10)
int      zh_tunnel_nat_peer(uint32_t ip);
void     zh_tunnel_nat_learn(uint32_t ip);                         /* a peer that polls us cannot be dialled: remember it */
/* zh_converge.c: peers admitted by a converged state, not an address (ZH_CONVERGE=1) */
/* zh_presets.c: every preset in one table (served at /api/presets) and a batch that loops through all of them; zh_onion_node.c: this node as an onion relay */
void     zh_presets_json(zh_sb_t *sb);
void     zh_presets_check_json(zh_sb_t *sb, const char *(*get)(const char *key));   /* foresee dud configurations: a verdict and findings for a proposal */
int      zh_presets_space(int print);
int      zh_presets_gamut(int print);                 /* every stack of up to three presets, in every order, judged */
void     zh_presets_gamut_json(zh_sb_t *sb, int safe);   /* safe: every blend mended first, so none is a dud */
void     zh_recover_before_change(void);   /* gentle recovery (zh_recover.c): keep the working env file before a change, confirm or revert after it */
void     zh_recover_after_change(void);
void     zh_recover_boot(void);
int      zh_recover_restore(void);
void     zh_recover_json(zh_sb_t *sb);
void     zh_presets_filter(int on);   /* offer only the presets that are available on this node (the API turns it on) */
void     zh_presets_apply_json(zh_sb_t *sb, const char *(*get)(const char *key), const char *id, int exp);   /* apply a preset by id, or a proposed state, to this node */
void     zh_presets_repair_json(zh_sb_t *sb, const char *(*get)(const char *key));   /* a proposal made usable: what changed and why, the pruned settings, the verdict */
void     zh_presets_invent_json(zh_sb_t *sb, unsigned seed, const int target[9]);   /* a new blend, never a dud, tuned toward a wanted profile */
void     zh_presets_suggest_json(zh_sb_t *sb, const int target[9], int safe);   /* blends that best match a wanted goal profile (0..3 per goal) */
int      zh_presets_batch(void);
int      zh_onion_start(void);
int      zh_onion_print_key(void);
int      zh_onion_circuits(void);                                    /* ZH_ONION_HOPS > 0: upstream TLS connections go through a circuit of mesh peers */
int      zh_onion_dial(uint32_t ip_nbo, uint16_t port);              /* a connected fd to ip:port through the circuit, or -1 (never falls back to a direct connection) */
/* zh_seal.c: the links between nodes are an unreadable stream (ZH_SEAL=1, ZH_SEAL_PORT) */
int      zh_seal_enabled(void);
int      zh_seal_start(void);
int      zh_seal_dial(uint32_t peer_ip, uint32_t local_ip);       /* a plain fd whose other side is sealed to the peer, or -1 */
int      zh_converge_enabled(void);
int      zh_converge_admits(uint32_t ip);                          /* locked and heard from lately */
void     zh_converge_handle_frame(const zchg_frame_t *frame);
void     zh_converge_tick(uint64_t now_ms);
void     zh_tunnel_learn_answer(const uint8_t *msg, size_t len);   /* every reply the sinkhole sends a client (the exit's allow-list of addresses) */

/* the hybrid pipe as an optional peer transport (zh_pipe.c; ZH_PIPE=1) */
void     zh_pipe_fill_fds(fd_set *rd, int *maxfd);
void     zh_pipe_tick(void);
int      zh_pipe_ready(uint32_t peer_ip);                       /* 1 if a session to this peer is up */
int      zh_pipe_send(uint32_t peer_ip, const uint8_t *msg, size_t len);   /* 0: queued, delivered whole and in order unless the session is lost; -1: use HTTP */
void     zh_pipe_stop(void);
void     zh_pipe_json(zh_sb_t *sb);                              /* counters and the peers with a session up, as a JSON object */
size_t   zh_tunnel_take_reply(const zchg_frame_t *frame, uint8_t *out, size_t cap);
int      zh_dhcp_enabled(void);
int      zh_dhcp_lookup_name(const char *name, uint32_t *ip_net);
int      zh_dhcp_lookup_ptr(uint32_t ip_net, char *out, size_t cap);
size_t   zh_dhcp_lease_count(void);
const zh_lease_t *zh_dhcp_lease_get(size_t i);
int      zh_dhcp_static_set(const char *mac, const char *ip, const char *host);
int      zh_dhcp_static_delete(const char *mac);
void     zh_dhcp_info(zh_sb_t *sb);        /* JSON object fragment with the configuration */

/* ---- stats / log ---------------------------------------------------------- */
#define ZH_QLOG_SIZE   4096
#define ZH_HIST_SLOTS  144                  /* 24 h of 10-minute buckets */
#define ZH_QT_SLOTS    12

typedef struct {
    uint64_t seq;
    uint64_t ts_ms;
    zh_addr_t client;
    uint16_t qtype;
    uint8_t  status, upstream, group;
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
void   zh_stats_record(const zh_addr_t *client, uint16_t qtype, int status, const char *domain,
                       uint32_t latency_ms, int upstream, int group);
void   zh_stats_tick(void);
void   zh_stats_shutdown(void);
size_t zh_log_count(void);
const zh_logent_t *zh_log_get(size_t newest_first_index);
size_t zh_unique_clients(void);
int    zh_hist_get(size_t i, uint64_t *epoch10, uint32_t *total, uint32_t *blocked, uint32_t *cached);
size_t zh_longterm_days(size_t days, uint64_t *day_epoch, uint64_t (*vals)[4], size_t cap);   /* total, blocked, cached, forwarded */
size_t zh_replayed(void);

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
                     const char *token, const zh_addr_t *peer, int via_tls, zh_resp_t *resp);

/* ---- lifecycle ------------------------------------------------------------ */
int    zh_init(zchg_transport_server_t *srv);

/* Runs the real zh_init() (binds the real configured sockets) then reports
 * PASS/FAIL per subsystem plus a live HMAC+CH-0 sign/verify round-trip
 * against LN_CLUSTER_SECRET, without entering the event loop or dropping
 * privileges - for `zchg_daemon --selftest` / a systemd ExecStartPre check.
 * Returns 0 if every check passed, 1 otherwise (never exits the process
 * itself - that's main()'s call). */
int    zh_selftest(zchg_transport_server_t *srv);
void   zh_fill_fds(fd_set *rd, int *maxfd);
void   zh_service(fd_set *rd);
void   zh_tick(void);
void   zh_shutdown(void);
void   zh_request_reload(void);          /* async-signal-safe */
void   zh_drop_privileges(void);
int    zh_blocking_active(void);
void   zh_gravity_update_start(void);
void   zh_gravity_tick(time_t now);
int    zh_gravity_last_rc(void);
long   zh_gravity_last_run(void);
int    zh_server_handle_sync_frame(const zchg_frame_t *frame);

#endif /* ZCHG_HOLE_H */
