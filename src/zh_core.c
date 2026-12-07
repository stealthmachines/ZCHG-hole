/*
 * zh_core.c - sinkhole lifecycle: configuration (environment), startup, the
 * per-loop tick, the gravity updater (forks scripts/zchg-gravity) and
 * privilege dropping after the privileged sockets are bound.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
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
            if (g_grav_last_rc == 0) zh_gravity_reload();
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

static void load_config(zchg_transport_server_t *srv) {
    memset(&ZH, 0, sizeof(ZH));
    ZH.srv = srv;

    snprintf(ZH.data_dir, sizeof(ZH.data_dir), "%s", envs("ZH_DATA_DIR", "/var/lib/zchg-hole"));
    if (zh_mkdir_p(ZH.data_dir) != 0) {
        fprintf(stderr, "[ZH] cannot create %s (%s); falling back to ./zh-data\n", ZH.data_dir, strerror(errno));
        snprintf(ZH.data_dir, sizeof(ZH.data_dir), "./zh-data");
        zh_mkdir_p(ZH.data_dir);
    }
    snprintf(ZH.hostname, sizeof(ZH.hostname), "%s", envs("ZH_HOSTNAME", "zchg.hole"));

    ZH.dns_port = (uint16_t)envl("ZH_DNS_PORT", 53);
    ZH.bind_ip = inet_addr(envs("ZH_DNS_BIND", "0.0.0.0"));

    /* upstreams */
    char ups[256];
    snprintf(ups, sizeof(ups), "%s", envs("ZH_UPSTREAMS", "1.1.1.1,9.9.9.9"));
    char *save = NULL;
    for (char *t = strtok_r(ups, ", ", &save); t && ZH.up_count < ZH_MAX_UP; t = strtok_r(NULL, ", ", &save)) {
        uint32_t ip; uint16_t port;
        if (zh_parse_hostport(t, &ip, &port, 53) == 0) {
            ZH.up_ip[ZH.up_count] = ip;
            ZH.up_port[ZH.up_count] = port;
            ZH.up_count++;
        } else fprintf(stderr, "[ZH] ignoring bad upstream '%s'\n", t);
    }

    const char *bm = envs("ZH_BLOCK_MODE", "null");
    ZH.block_mode = strcmp(bm, "nxdomain") == 0 ? ZH_BLOCK_NXDOMAIN : strcmp(bm, "ip") == 0 ? ZH_BLOCK_IP : ZH_BLOCK_NULL;
    if (ZH.block_mode == ZH_BLOCK_IP) {
        ZH.block_ip4 = inet_addr(envs("ZH_BLOCK_IP", "0.0.0.0"));
        if (ZH.block_ip4 == INADDR_NONE) { ZH.block_mode = ZH_BLOCK_NULL; fprintf(stderr, "[ZH] bad ZH_BLOCK_IP, using null mode\n"); }
    }

    ZH.privacy = (int)envl("ZH_PRIVACY", 0);
    if (ZH.privacy < 0 || ZH.privacy > 3) ZH.privacy = 0;
    ZH.rate_limit = (int)envl("ZH_RATE_LIMIT", 1000);
    ZH.open_resolver = (int)envl("ZH_OPEN", 0);

    char nets[512];
    snprintf(nets, sizeof(nets), "%s", envs("ZH_ALLOW_NETS", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10"));
    for (char *t = strtok_r(nets, ", ", &save); t && ZH.acl_count < ZH_MAX_ACL; t = strtok_r(NULL, ", ", &save)) {
        uint32_t net, mask;
        if (zh_parse_cidr(t, &net, &mask) == 0) {
            ZH.acl[ZH.acl_count].net = net;
            ZH.acl[ZH.acl_count].mask = mask;
            ZH.acl_count++;
        } else fprintf(stderr, "[ZH] ignoring bad ZH_ALLOW_NETS entry '%s'\n", t);
    }

    long ce = envl("ZH_CACHE_SIZE", 16384);
    ZH.cache_entries = ce < 256 ? 256 : (size_t)ce;
    ZH.cache_min_ttl = (uint32_t)envl("ZH_CACHE_MIN_TTL", 0);
    ZH.cache_max_ttl = (uint32_t)envl("ZH_CACHE_MAX_TTL", 86400);

    ZH.blocking_enabled = 1;
    ZH.qlog_disk = (int)envl("ZH_QUERY_LOG", 1);
    ZH.grav_interval_h = (int)envl("ZH_GRAVITY_INTERVAL_H", 168);
    snprintf(ZH.grav_script, sizeof(ZH.grav_script), "%s", envs("ZH_GRAVITY_SCRIPT", "./scripts/zchg-gravity"));
    if (access(ZH.grav_script, X_OK) != 0 && access("/opt/zchg-hole/zchg-gravity", X_OK) == 0)
        snprintf(ZH.grav_script, sizeof(ZH.grav_script), "/opt/zchg-hole/zchg-gravity");

    /* cluster peers */
    ZH.sync_interval = (int)envl("ZH_SYNC_INTERVAL", 300);
    ZH.peer_port = (uint16_t)envl("ZH_PEER_PORT", srv ? srv->port : 8080);
    char peers[512];
    snprintf(peers, sizeof(peers), "%s", envs("ZH_PEERS", ""));
    for (char *t = strtok_r(peers, ", ", &save); t && ZH.peer_count < ZCHG_MAX_PEERS; t = strtok_r(NULL, ", ", &save)) {
        struct in_addr a;
        if (inet_pton(AF_INET, t, &a) != 1) { fprintf(stderr, "[ZH] ignoring bad peer '%s'\n", t); continue; }
        if (srv && a.s_addr == srv->local_ip) continue;
        ZH.peers[ZH.peer_count++] = a.s_addr;
        /* also seed the ZCHG lattice so the native gossip loop knows them */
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
    load_config(srv);
    load_admin_token();
    write_default_adlists();
    zh_stats_init();
    if (zh_lists_init() != 0) return -1;
    if (zh_dns_init() != 0) return -1;
    zh_sync_init();
    g_grav_last_run = newest_list_mtime();       /* 0 on a fresh install -> first tick fetches lists */

    char bind[INET_ADDRSTRLEN];
    struct in_addr ba = { .s_addr = ZH.bind_ip };
    inet_ntop(AF_INET, &ba, bind, sizeof(bind));
    fprintf(stderr, "[ZH] ZCHG Sinkhole %s: DNS %s:%u, %d upstream(s), block mode %s, privacy %d, %d peer(s)\n",
            ZH_VERSION, bind, ZH.dns_port, ZH.up_count,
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

void zh_fill_fds(fd_set *rd, int *maxfd) { zh_dns_fill_fds(rd, maxfd); }
void zh_service(fd_set *rd) { zh_dns_service(rd); }

void zh_tick(void) {
    if (g_reload) {
        g_reload = 0;
        fprintf(stderr, "[ZH] reload requested\n");
        zh_reload_local();
        zh_gravity_reload();
    }
    uint64_t now = zh_now_ms();
    zh_dns_tick(now);

    static uint64_t last_slow;
    if (now - last_slow >= 1000) {
        last_slow = now;
        time_t t = time(NULL);
        zh_stats_tick();
        zh_sync_tick(t);
        zh_gravity_tick(t);
        (void)zh_blocking_active();               /* expires a timed disable */
    }
}
