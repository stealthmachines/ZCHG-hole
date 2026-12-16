/*
 * zh_core.c - sinkhole lifecycle: configuration (environment), startup, the
 * per-loop tick, the gravity updater (forks scripts/zchg-gravity) and
 * privilege dropping after the privileged sockets are bound.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zh_config.h"
#include "zh_dnssec.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

zh_t ZH;

static volatile sig_atomic_t g_reload;
static pid_t g_gravity_pid;
static time_t g_grav_last_run;
static int g_grav_last_rc = -1;

void zh_request_reload(void) { g_reload = 1; }

static const char *envs(const char *k, const char *d) {
    const char *v = getenv(k);
    return (v && *v) ? v : d;
}

static long envl(const char *k, long d) {
    const char *v = getenv(k);
    if (!v || !*v) return d;
    char *end = NULL;
    long r = strtol(v, &end, 10);
    return (end && *end == '\0') ? r : d;
}

int zh_blocking_active(void) {
    if (ZH.blocking_enabled) return 1;
    if (ZH.blocking_disabled_until && time(NULL) >= ZH.blocking_disabled_until) {
        ZH.blocking_enabled = 1;
        ZH.blocking_disabled_until = 0;
        return 1;
    }
    return 0;
}

/* ---- admin token ----------------------------------------------------------- */

static void load_admin_token(void) {
    const char *env = getenv("ZH_ADMIN_TOKEN");
    if (env && *env) {
        if (strlen(env) < 12) fprintf(stderr, "[ZH] WARNING: ZH_ADMIN_TOKEN is short; use at least 20 characters\n");
        snprintf(ZH.admin_token, sizeof(ZH.admin_token), "%s", env);
        return;
    }
    char path[300];
    snprintf(path, sizeof(path), "%s/admin.token", ZH.data_dir);
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(ZH.admin_token, sizeof(ZH.admin_token), f)) {
            size_t n = strlen(ZH.admin_token);
            while (n && (ZH.admin_token[n - 1] == '\n' || ZH.admin_token[n - 1] == '\r')) ZH.admin_token[--n] = '\0';
        }
        fclose(f);
        if (strlen(ZH.admin_token) >= 12) return;
    }
    uint8_t raw[24];
    zh_rand(raw, sizeof(raw));
    for (size_t i = 0; i < sizeof(raw); i++) sprintf(ZH.admin_token + i * 2, "%02x", raw[i]);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        if (write(fd, ZH.admin_token, strlen(ZH.admin_token)) < 0) { /* best effort */ }
        if (write(fd, "\n", 1) < 0) { /* best effort */ }
        close(fd);
        fprintf(stderr, "[ZH] generated admin token, stored in %s (mode 0600)\n", path);
    } else {
        fprintf(stderr, "[ZH] generated an in-memory admin token (cannot write %s); set ZH_ADMIN_TOKEN to persist\n", path);
    }
}

/* ---- gravity updater --------------------------------------------------------- */

static void write_default_adlists(void) {
    char path[300];
    snprintf(path, sizeof(path), "%s/adlists.txt", ZH.data_dir);
    if (access(path, F_OK) == 0) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs("# One list URL per line. hosts files, plain domain lists, ||domain^ adblock\n"
          "# lists and dnsmasq address=/d/ip lists are understood.\n"
          "# Run scripts/zchg-gravity (or POST /api/gravity/update) after editing.\n"
          "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts\n", f);
    fclose(f);
}

static time_t newest_list_mtime(void) {
    char dir[300];
    snprintf(dir, sizeof(dir), "%s/lists", ZH.data_dir);
    DIR *d = opendir(dir);
    time_t best = 0;
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char p[600];
        struct stat st;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        if (stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_mtime > best) best = st.st_mtime;
    }
    closedir(d);
    return best;
}

void zh_gravity_update_start(void) {
    if (g_gravity_pid > 0) return;
    if (access(ZH.grav_script, X_OK) != 0) {
        fprintf(stderr, "[ZH] gravity script %s is not executable; set ZH_GRAVITY_SCRIPT\n", ZH.grav_script);
        g_grav_last_run = time(NULL);
        g_grav_last_rc = 127;
        return;
    }
    setenv("ZH_DATA_DIR", ZH.data_dir, 1);
    pid_t pid = fork();
    if (pid < 0) { perror("[ZH] fork"); return; }
    if (pid == 0) {
        char log[300];
        snprintf(log, sizeof(log), "%s/gravity.log", ZH.data_dir);
        int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0640);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); close(fd); }
        char *argv[] = { ZH.grav_script, NULL };
        execv(ZH.grav_script, argv);
        _exit(127);
    }
    g_gravity_pid = pid;
    ZH.grav_updating = 1;
    g_grav_last_run = time(NULL);
    fprintf(stderr, "[ZH] gravity update started (pid %d)\n", (int)pid);
}

void zh_gravity_tick(time_t now) {
    if (g_gravity_pid > 0) {
        int st = 0;
        pid_t r = waitpid(g_gravity_pid, &st, WNOHANG);
        if (r == g_gravity_pid) {
            g_gravity_pid = 0;
            ZH.grav_updating = 0;
            g_grav_last_rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128;
            fprintf(stderr, "[ZH] gravity update finished (rc=%d)\n", g_grav_last_rc);
            if (g_grav_last_rc == 0) zh_gravity_reload_async();
        }
        return;
    }
    if (ZH.grav_interval_h > 0 && now - g_grav_last_run >= (time_t)ZH.grav_interval_h * 3600)
        zh_gravity_update_start();
}

/* exported for the API */
int  zh_gravity_last_rc(void) { return g_grav_last_rc; }
long zh_gravity_last_run(void) { return (long)g_grav_last_run; }

/* ---- config -------------------------------------------------------------------- */

int zh_upstream_parse(const char *spec, zh_upstream_t *up) {
    memset(up, 0, sizeof(*up));
    snprintf(up->label, sizeof(up->label), "%s", spec);
    char buf[200];
    snprintf(buf, sizeof(buf), "%s", spec);
    char *sni = strchr(buf, '#');
    if (sni) *sni++ = '\0';
    char *rest = buf;
    up->proto = ZH_UP_UDP; up->port = 53;
    if (strncmp(rest, "tls://", 6) == 0)   { up->proto = ZH_UP_DOT; up->port = 853; rest += 6; up->authenticated = 1; }
    else if (strncmp(rest, "https://", 8) == 0) { up->proto = ZH_UP_DOH; up->port = 443; rest += 8; up->authenticated = 1; }
    else if (strncmp(rest, "tcp://", 6) == 0) { up->proto = ZH_UP_TCP; rest += 6; }
    else if (strncmp(rest, "udp://", 6) == 0) { rest += 6; }
    /* hdgl://peer-ip: forward over the authenticated cluster frame carrier
     * (zh_hdglfwd.c) instead of speaking DNS/TLS/HTTPS to it directly. Always
     * HMAC+CH-0 authenticated via the shared cluster secret, so this is
     * "trusted" the same way tls:// is. Port is ignored - cluster peers are
     * always reached on this node's own LN_HTTP_PORT. */
    else if (strncmp(rest, "hdgl://", 7) == 0) { up->proto = ZH_UP_HDGL; rest += 7; up->authenticated = 1; }
    snprintf(up->path, sizeof(up->path), "/dns-query");
    char *slash = strchr(rest, '/');
    if (slash && up->proto == ZH_UP_DOH) { snprintf(up->path, sizeof(up->path), "%s", slash); *slash = '\0'; }
    if (zh_hostport_parse(rest, &up->addr, &up->port, up->port) != 0) {
        /* plain upstreams and cluster peers (hdgl://) need a literal IP - no DNS lookup of our own DNS upstreams */
        if (up->proto == ZH_UP_UDP || up->proto == ZH_UP_TCP || up->proto == ZH_UP_HDGL) return -1;
        char *colon = strrchr(rest, ':');
        if (colon) { *colon = '\0'; up->port = (uint16_t)atoi(colon + 1); }
        snprintf(up->host, sizeof(up->host), "%s", rest);
        up->addr.fam = 0;
    }
    if (sni && *sni) snprintf(up->host, sizeof(up->host), "%s", sni);
    return 0;
}

static void load_config(zchg_transport_server_t *srv) {
    memset(&ZH, 0, sizeof(ZH));
    ZH.srv = srv;
    ZH.started_at = time(NULL);

    snprintf(ZH.data_dir, sizeof(ZH.data_dir), "%s", envs("ZH_DATA_DIR", "/var/lib/zchg-hole"));
    if (zh_mkdir_p(ZH.data_dir) != 0) {
        fprintf(stderr, "[ZH] cannot create %s (%s); falling back to ./zh-data\n", ZH.data_dir, strerror(errno));
        snprintf(ZH.data_dir, sizeof(ZH.data_dir), "./zh-data");
        zh_mkdir_p(ZH.data_dir);
    }
    snprintf(ZH.hostname, sizeof(ZH.hostname), "%s", envs("ZH_HOSTNAME", "zchg.hole"));
    snprintf(ZH.domain, sizeof(ZH.domain), "%s", envs("ZH_DOMAIN", "lan"));
    if (srv && srv->local_ip) { ZH.self_addr.fam = 4; memcpy(ZH.self_addr.b, &srv->local_ip, 4); }

    ZH.dns_port = (uint16_t)envl("ZH_DNS_PORT", 53);
    snprintf(ZH.dns_bind4, sizeof(ZH.dns_bind4), "%s", envs("ZH_DNS_BIND", "0.0.0.0"));
    snprintf(ZH.dns_bind6, sizeof(ZH.dns_bind6), "%s", envs("ZH_DNS_BIND6", "::"));
    if (strcmp(ZH.dns_bind4, "off") == 0) ZH.dns_bind4[0] = '\0';
    if (strcmp(ZH.dns_bind6, "off") == 0) ZH.dns_bind6[0] = '\0';

    char ups[600];
    snprintf(ups, sizeof(ups), "%s", envs("ZH_UPSTREAMS", "1.1.1.1,9.9.9.9"));
    char *save = NULL;
    for (char *t = strtok_r(ups, ", ", &save); t && ZH.up_count < ZH_MAX_UP; t = strtok_r(NULL, ", ", &save)) {
        if (zh_upstream_parse(t, &ZH.up[ZH.up_count]) == 0) ZH.up_count++;
        else fprintf(stderr, "[ZH] ignoring bad upstream '%s'\n", t);
    }

    /* ZH_ITERATIVE unset: iterate from root hints only when no upstream was
     * configured at all (Phase 1 default - "upstreams become optional").
     * ZH_ITERATIVE=1 forces it on even with upstreams set, which keeps
     * those upstreams as the one-retry fallback in fail_or_retry() if a
     * root-hints resolution fails. ZH_ITERATIVE=0 forces it off. */
    const char *iter_env = getenv("ZH_ITERATIVE");
    ZH.iter_mode = (iter_env && *iter_env) ? (envl("ZH_ITERATIVE", 0) != 0) : (ZH.up_count == 0);
    if (ZH.iter_mode)
        fprintf(stderr, "[ZH] iterative resolution from root hints is ON%s\n",
                ZH.up_count ? " (configured upstreams kept as fallback)" : " (no upstreams configured)");
    else if (ZH.up_count == 0)
        fprintf(stderr, "[ZH] WARNING: no upstreams configured and ZH_ITERATIVE=0 - all queries will SERVFAIL\n");

    ZH.dnssec_enabled = ZH.iter_mode && (int)envl("ZH_DNSSEC", 0);
    if (ZH.dnssec_enabled) {
        zh_dnssec_init();
        fprintf(stderr, "[ZH] local DNSSEC validation is ON (root trust anchor %s)\n",
                getenv("ZH_DNSSEC_TA") && *getenv("ZH_DNSSEC_TA") ? getenv("ZH_DNSSEC_TA") : "built-in");
    } else if ((int)envl("ZH_DNSSEC", 0) && !ZH.iter_mode) {
        fprintf(stderr, "[ZH] ZH_DNSSEC=1 has no effect without iterative resolution (ZH_ITERATIVE=1 or no ZH_UPSTREAMS) - a plain forwarder cannot locally validate\n");
    }

    ZH.hdgl_upstream_accept = (int)envl("ZH_HDGL_UPSTREAM", 0);
    if (ZH.hdgl_upstream_accept)
        fprintf(stderr, "[ZH] answering hdgl:// DNS-forward requests from cluster peers is ON\n");

    const char *bm = envs("ZH_BLOCK_MODE", "null");
    ZH.block_mode = strcmp(bm, "nxdomain") == 0 ? ZH_BLOCK_NXDOMAIN : strcmp(bm, "ip") == 0 ? ZH_BLOCK_IP : ZH_BLOCK_NULL;
    if (ZH.block_mode == ZH_BLOCK_IP) {
        zh_addr_t b4;
        if (zh_addr_parse(envs("ZH_BLOCK_IP", "0.0.0.0"), &b4) == 0 && b4.fam == 4) memcpy(&ZH.block_ip4, b4.b, 4);
        else { ZH.block_mode = ZH_BLOCK_NULL; fprintf(stderr, "[ZH] bad ZH_BLOCK_IP, using null mode\n"); }
        zh_addr_t b6;
        if (zh_addr_parse(envs("ZH_BLOCK_IP6", ""), &b6) == 0 && b6.fam == 6) { ZH.block_ip6_set = 1; memcpy(ZH.block_ip6, b6.b, 16); }
    }

    ZH.privacy = (int)envl("ZH_PRIVACY", 0);
    if (ZH.privacy < 0 || ZH.privacy > 3) ZH.privacy = 0;
    ZH.rate_limit = (int)envl("ZH_RATE_LIMIT", 1000);
    ZH.open_resolver = (int)envl("ZH_OPEN", 0);

    char nets[768];
    snprintf(nets, sizeof(nets), "%s", envs("ZH_ALLOW_NETS", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.1.0/16,169.254.0.0/16,100.64.0.0/10,::1/128,fc00::/7,fe80::/10"));
    for (char *t = strtok_r(nets, ", ", &save); t && ZH.acl_count < ZH_MAX_ACL; t = strtok_r(NULL, ", ", &save)) {
        if (zh_cidr_parse(t, &ZH.acl[ZH.acl_count]) == 0) ZH.acl_count++;
        else fprintf(stderr, "[ZH] ignoring bad ZH_ALLOW_NETS entry '%s'\n", t);
    }

    long ce = envl("ZH_CACHE_SIZE", 16384);
    ZH.cache_entries = ce < 256 ? 256 : (size_t)ce;
    ZH.cache_min_ttl = (uint32_t)envl("ZH_CACHE_MIN_TTL", 0);
    ZH.cache_max_ttl = (uint32_t)envl("ZH_CACHE_MAX_TTL", 86400);

    ZH.blocking_enabled = 1;
    ZH.qlog_disk = (int)envl("ZH_QUERY_LOG", 1);
    const char *ap = envs("ZH_ADMIN_PLAIN", "loopback");
    ZH.admin_plain = strcmp(ap, "1") == 0 ? 1 : strcmp(ap, "0") == 0 ? 0 : 2;
    ZH.admin_tls_port = (int)envl("ZH_ADMIN_TLS_PORT", 8443);
    snprintf(ZH.tls_cert, sizeof(ZH.tls_cert), "%s", envs("ZH_TLS_CERT", ""));
    snprintf(ZH.tls_key, sizeof(ZH.tls_key), "%s", envs("ZH_TLS_KEY", ""));
    ZH.grav_interval_h = (int)envl("ZH_GRAVITY_INTERVAL_H", 168);
    snprintf(ZH.grav_script, sizeof(ZH.grav_script), "%s", envs("ZH_GRAVITY_SCRIPT", "./scripts/zchg-gravity"));
    if (access(ZH.grav_script, X_OK) != 0 && access("/opt/zchg-hole/zchg-gravity", X_OK) == 0)
        snprintf(ZH.grav_script, sizeof(ZH.grav_script), "/opt/zchg-hole/zchg-gravity");

    ZH.sync_interval = (int)envl("ZH_SYNC_INTERVAL", 300);
    ZH.peer_port = (uint16_t)envl("ZH_PEER_PORT", srv ? srv->port : 8080);
    char peers[512];
    snprintf(peers, sizeof(peers), "%s", envs("ZH_PEERS", ""));
    for (char *t = strtok_r(peers, ", ", &save); t && ZH.peer_count < ZCHG_MAX_PEERS; t = strtok_r(NULL, ", ", &save)) {
        struct in_addr a;
        if (inet_pton(AF_INET, t, &a) != 1) { fprintf(stderr, "[ZH] ignoring bad peer '%s'\n", t); continue; }
        if (srv && a.s_addr == srv->local_ip) continue;
        ZH.peers[ZH.peer_count++] = a.s_addr;
        if (srv && srv->lattice.peer_count < ZCHG_MAX_PEERS) {
            zchg_peer_t *p = &srv->lattice.peers[srv->lattice.peer_count++];
            memset(p, 0, sizeof(*p));
            p->ip_addr = a.s_addr;
            p->port = ZH.peer_port;
            p->is_healthy = 1;
        }
    }
}

int zh_init(zchg_transport_server_t *srv) {
    zh_config_load_env_file();  /* ZH_ENV_FILE, if present - never overrides env already set */
    zh_recover_boot();          /* a changed configuration on trial: count this start, or put the last good one back (zh_recover.c) */
    load_config(srv);
    load_admin_token();
    write_default_adlists();
    /* 64, not 4 or 16: in recursive mode each worker blocks on the network
     * for a query's whole multi-hop resolution (CPU use is tiny), so the
     * pool size is the number of cold lookups in flight at once. A single
     * page load on a cold cache asks A+AAAA+HTTPS for dozens of names; 16
     * let that queue for many seconds. Idle threads cost only stack
     * address space. */
    if (zh_worker_init((int)envl("ZH_WORKERS", 64)) != 0) return -1;
    if (zh_tls_init() != 0) return -1;
    zh_stats_init();
    if (zh_lists_init() != 0) return -1;
    if (zh_dns_init() != 0) return -1;
    if (zh_dhcp_init() != 0) return -1;
    if (zh_dhcp6_init() != 0) return -1;
    (void)zh_mdns_init();    /* advisory only - see zh_mdns.c: ZH_PEERS still works without it */
    if (zh_tunnel_init() != 0) return -1;
    zh_seal_start();
    zh_onion_start();
    if (zh_admin_tls_start() != 0) return -1;
    zh_sync_init();
    g_grav_last_run = newest_list_mtime();

    fprintf(stderr, "[ZH] ZCHG Sinkhole %s: DNS port %u (v4 '%s', v6 '%s'), %d upstream(s), block mode %s, privacy %d, %d peer(s)\n",
            ZH_VERSION, ZH.dns_port, ZH.dns_bind4, ZH.dns_bind6, ZH.up_count,
            ZH.block_mode == ZH_BLOCK_NXDOMAIN ? "nxdomain" : ZH.block_mode == ZH_BLOCK_IP ? "ip" : "null",
            ZH.privacy, ZH.peer_count);
    if (ZH.open_resolver) fprintf(stderr, "[ZH] WARNING: ZH_OPEN=1, resolver answers ANY client (do not expose to the internet)\n");
    return 0;
}

/* ---- privilege drop ---------------------------------------------------------- */

static void chown_dir(const char *dir, uid_t uid, gid_t gid) {
    if (chown(dir, uid, gid) != 0) { /* best effort */ }
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[600];
        struct stat st;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        if (lstat(p, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) chown_dir(p, uid, gid);
        else if (S_ISREG(st.st_mode) && chown(p, uid, gid) != 0) { /* best effort */ }
    }
    closedir(d);
}

void zh_drop_privileges(void) {
    const char *user = getenv("ZH_RUN_USER");
    if (!user || !*user) {
        if (getuid() == 0) fprintf(stderr, "[ZH] running as root; set ZH_RUN_USER=<user> to drop privileges after binding\n");
        return;
    }
    if (getuid() != 0) return;
    struct passwd *pw = getpwnam(user);
    if (!pw) { fprintf(stderr, "[ZH] ZH_RUN_USER '%s' not found; staying root\n", user); return; }
    chown_dir(ZH.data_dir, pw->pw_uid, pw->pw_gid);
    if (initgroups(user, pw->pw_gid) != 0 || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
        fprintf(stderr, "[ZH] failed to drop privileges: %s\n", strerror(errno));
        exit(1);
    }
    if (setuid(0) == 0) { fprintf(stderr, "[ZH] privilege drop did not stick\n"); exit(1); }
    fprintf(stderr, "[ZH] dropped privileges to %s\n", user);
}

/* ---- loop hooks ---------------------------------------------------------------- */

void zh_fill_fds(fd_set *rd, int *maxfd) { zh_dns_fill_fds(rd, maxfd); zh_dhcp_fill_fds(rd, maxfd); zh_dhcp6_fill_fds(rd, maxfd); zh_mdns_fill_fds(rd, maxfd); zh_tunnel_fill_fds(rd, maxfd); zh_pipe_fill_fds(rd, maxfd); }
void zh_service(fd_set *rd) { zh_dns_service(rd); zh_dhcp_service(rd); zh_dhcp6_service(rd); zh_mdns_service(rd); zh_tunnel_service(rd); }

void zh_shutdown(void) { zh_pipe_stop(); zh_stats_shutdown(); }

/* Feed the living lattice what this node is actually experiencing -
 * resolver latency, query load, free storage - and let it breathe once.
 * It couples to every peer's gossiped wave, plucks itself on a shock and
 * relaxes toward LOCK; its weights and genome are what gossip carries. */
static void zh_lattice_breathe(void) {
    if (!ZH.srv) return;
    zchg_lattice_t *lat = &ZH.srv->lattice;
    double best = -1.0;
    for (int i = 0; i < ZH.up_count; i++) {
        double e = ZH.up[i].ema;
        if (e > 0 && (best < 0 || e < best)) best = e;
    }
    static uint64_t last_total;
    static int primed;
    double load = -1.0;
    if (primed) load = (double)(ZS.total - last_total);
    last_total = ZS.total;
    primed = 1;
    double storage_gb = -1.0;
    struct statvfs vfs;
    if (statvfs(ZH.data_dir[0] ? ZH.data_dir : "/", &vfs) == 0)
        storage_gb = (double)vfs.f_bavail * (double)vfs.f_frsize / (1024.0 * 1024.0 * 1024.0);
    hdgl_living_observe(&lat->living, best, load, storage_gb);
    zchg_provisioner_run(lat, lat->cycle_number);
}

void zh_tick(void) {
    zh_worker_service();
    if (g_reload) {
        g_reload = 0;
        fprintf(stderr, "[ZH] reload requested\n");
        zh_reload_local();
        zh_gravity_reload_async();
    }
    uint64_t now = zh_now_ms();
    zh_dns_tick(now);
    zh_mdns_tick(now);
    zh_pipe_tick();
    zh_converge_tick(now);

    static uint64_t last_slow;
    if (now - last_slow >= 1000) {
        last_slow = now;
        time_t t = time(NULL);
        zh_stats_tick();
        zh_dhcp_tick(t);
        zh_dhcp6_tick(t);
        zh_tunnel_tick(t);
        zh_sync_tick(t);
        zh_gravity_tick(t);
        (void)zh_blocking_active();
        zh_lattice_breathe();
    }
}
