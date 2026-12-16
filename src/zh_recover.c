#define _GNU_SOURCE
/*
 * zh_recover.c - gentle recovery: a changed configuration must prove itself, or the node puts the last good one back.
 *
 * A setting changed from the dashboard (a preset, a blend, one value) is written to the env file as always. Before the first write of a change, the env
 * file as it was is kept in the data directory (env.good) and a marker (env.trial) says "a change is on trial". Then:
 *   - The node asks its own DNS port for a first-party name (ZH_RECOVER_NAME, default zchg.org) once ZH_RECOVER_SECS (default 30) have passed with no
 *     further change. An answer: the change is confirmed, env.good becomes this configuration, the marker goes.
 *   - No answer after four tries: env.good is copied back over the env file and the daemon exits with status 75, so the service manager starts it again
 *     with the old configuration. The trial marker is cleared, so this happens once, not in a loop.
 *   - A start that finds the marker counts itself; a fourth start (eight counts) without a confirmation in between (the new configuration crashes the daemon) puts the
 *     last good one back at once. So a bad change takes one node down for about a minute at most, and never for good.
 * A fresh install has no env.good: its first successful probe becomes the baseline. ZH_RECOVER=0 turns all of this off. Recovery is per node and local:
 * a change made on one node is never rolled out to the others by this code, so a bad change cannot spread.
 * The files live in the data directory because the service may write only there and to the env file itself (ProtectSystem=strict).
 * A probe that fails because the network outside is down also reverts the change, which is the safe side to err on. */
#include "zchg_hole.h"
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *env_file(void) { const char *v = getenv("ZH_ENV_FILE"); return (v && *v) ? v : "/etc/zchg-hole.env"; }
static void rpath(char *b, size_t n, const char *name) { const char *d = getenv("ZH_DATA_DIR"); snprintf(b, n, "%s/%s", (d && *d) ? d : "/var/lib/zchg-hole", name); }
static int enabled(void) { const char *v = getenv("ZH_RECOVER"); return !(v && v[0] == '0'); }
static int secs(void) { const char *v = getenv("ZH_RECOVER_SECS"); int s = v ? atoi(v) : 30; return s < 3 ? 3 : s > 600 ? 600 : s; }

static int copy_file(const char *src, const char *dst) {      /* the destination is overwritten in place: the env file may be one bind-mounted file we cannot rename over */
    FILE *in = fopen(src, "rb"); if (!in) return -1;
    char *buf = NULL; size_t cap = 0, len = 0; char tmp[4096]; size_t r;
    while ((r = fread(tmp, 1, sizeof tmp, in)) > 0) { if (len + r > cap) { cap = (len + r) * 2; char *nb = realloc(buf, cap); if (!nb) { free(buf); fclose(in); return -1; } buf = nb; } memcpy(buf + len, tmp, r); len += r; }
    fclose(in);
    FILE *out = fopen(dst, "wb"); if (!out) { free(buf); return -1; }
    int ok = len == 0 || fwrite(buf, 1, len, out) == len; ok = fclose(out) == 0 && ok; free(buf); return ok ? 0 : -1;
}
static long file_time(const char *p) { struct stat st; return stat(p, &st) == 0 ? (long)st.st_mtime : 0; }
static int read_boots(const char *marker) { FILE *f = fopen(marker, "r"); int b = 0; if (f) { if (fscanf(f, "boots=%d", &b) != 1) b = 0; fclose(f); } return b; }
static int marker_links(const char *marker) { FILE *f = fopen(marker, "r"); char ln[80]; int l = -1; if (f) { while (fgets(ln, sizeof ln, f)) sscanf(ln, "links=%d", &l); fclose(f); } return l; }
/* links = how many peers answered a real exchange (sealed handshake, or an HTTP reply) BEFORE the change; -1 = not measured. It is kept in the marker so a
 * restart does not lose it. */
static void write_marker(const char *marker, int boots, int links) { if (links == -2) links = marker_links(marker); FILE *f = fopen(marker, "w"); if (f) { fprintf(f, "boots=%d\nchanged=%ld\nlinks=%d\n", boots, (long)time(NULL), links); fclose(f); } }

#include "zchg_transport.h"
static int link_ok(const char *ip) {
    struct in_addr ia; ia.s_addr = zh_key_from_text(ip); if (ia.s_addr == 0) return 0;
    const char *hp = getenv("LN_HTTP_PORT"); int fd = zchg_transport_socket_connect(ia.s_addr, (uint16_t)((hp && *hp) ? atoi(hp) : 8080), 0); if (fd < 0) return 0;
    int ok = 1;
    if (!zh_seal_enabled()) { const char rq[] = "GET / HTTP/1.0\r\n\r\n"; char b[8] = ""; ok = 0; struct timeval to = { 2, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof to);
        if (write(fd, rq, sizeof rq - 1) > 0 && read(fd, b, 5) == 5 && !memcmp(b, "HTTP/", 5)) ok = 1; }
    close(fd); return ok;
}
/* the peers and the tunnel peer this node depends on: how many answer now. A change that cuts the node off from them is as bad as one that stops DNS. */
static int links_now(int *configured) {
    char list[1200]; const char *a = getenv("ZH_PEERS"), *b = getenv("ZH_TUNNEL_PEER"); snprintf(list, sizeof list, "%s,%s", b ? b : "", a ? a : "");
    int n = 0, ok = 0; for (char *sv, *tok = strtok_r(list, ", ", &sv); tok && n < 5; tok = strtok_r(NULL, ", ", &sv)) { n++; if (link_ok(tok)) ok++; }
    if (configured) *configured = n; return ok;
}
static volatile long g_changed; static volatile int g_thread, g_baseline;

/* ask this node's own DNS port for the probe name: an answer with at least one record */
static int probe_once(const char *host) {
    const char *port = getenv("ZH_DNS_PORT"), *name = getenv("ZH_RECOVER_NAME"); if (!name || !*name) name = "zchg.org";
    unsigned char q[300]; int n = 0; q[n++] = 0x5a; q[n++] = 0x5b; q[n++] = 1; q[n++] = 0; q[n++] = 0; q[n++] = 1; for (int i = 0; i < 6; i++) q[n++] = 0;
    const char *p = name; while (*p) { const char *e = strchr(p, '.'); size_t l = e ? (size_t)(e - p) : strlen(p); if (!l || l > 63 || n + (int)l + 6 > (int)sizeof q) return 0; q[n++] = (unsigned char)l; memcpy(q + n, p, l); n += (int)l; p += l; if (e) p++; }
    q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((unsigned short)((port && *port) ? atoi(port) : 53)); if (inet_pton(AF_INET, host, &a.sin_addr) != 1) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0); if (fd < 0) return 0;
    int ok = 0; if (sendto(fd, q, (size_t)n, 0, (struct sockaddr *)&a, sizeof a) == n) {
        fd_set rf; FD_ZERO(&rf); FD_SET(fd, &rf); struct timeval tv = { 8, 0 };
        if (select(fd + 1, &rf, NULL, NULL, &tv) > 0) { unsigned char r[512]; ssize_t m = recv(fd, r, sizeof r, 0); if (m >= 12 && (r[3] & 15) == 0 && (r[6] << 8 | r[7]) > 0) ok = 1; } }
    close(fd); return ok;
}
static int probe(void) {
    const char *own = getenv("LN_LOCAL_NODE"); char marker[400]; rpath(marker, sizeof marker, "env.trial"); int before = marker_links(marker);
    for (int t = 0; t < 4; t++) {
        if (probe_once("127.0.0.1") || (own && *own && probe_once(own))) {
            int cfg = 0, now = links_now(&cfg);
            if (cfg == 0 || before <= 0 || now > 0) return 1;       /* no peers, or none answered before the change either, or at least one answers still */
            fprintf(stderr, "[ZH] recover: DNS answers, but none of the %d peers answers any more (%d did before this change)\n", cfg, before);
        }
        sleep(3); }
    return 0;
}
static void commit(void) {
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    if (copy_file(env_file(), good) == 0) fprintf(stderr, "[ZH] recover: the configuration answered its first-party name: kept as the last known good one\n");
    unlink(marker);
}
static void rollback(void) {
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    if (copy_file(good, env_file()) == 0) { unlink(marker); fprintf(stderr, "[ZH] recover: the changed configuration did not answer its first-party name, the last known good one is back; restarting\n"); fflush(stderr); _exit(75); }
    fprintf(stderr, "[ZH] recover: could not put the last known good configuration back (%s)\n", strerror(errno));
}
static void *probation(void *arg) {
    (void)arg;
    for (;;) {
        while (time(NULL) - g_changed < secs()) sleep(1);
        long seen = g_changed; int ok = probe();
        if (g_changed != seen) continue;                       /* another change arrived while we asked: start over */
        if (ok) { commit(); break; }
        if (g_baseline) { fprintf(stderr, "[ZH] recover: no last known good configuration yet, and this one does not answer; nothing to go back to\n"); break; }
        rollback(); break;
    }
    g_thread = 0; return NULL;
}
static void arm(void) {
    g_changed = (long)time(NULL); if (g_thread) return; g_thread = 1;
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, probation, NULL) != 0) { g_thread = 0; }
    pthread_attr_destroy(&at);
}

/* before the first write of a change: keep what works */
void zh_recover_before_change(void) {
    if (!enabled()) return;
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    if (file_time(marker)) return;                              /* a change is already on trial: env.good is still the one that worked */
    if (copy_file(env_file(), good) == 0) { int cfg = 0, ok = links_now(&cfg); write_marker(marker, 0, cfg ? ok : -1); }
}
void zh_recover_after_change(void) { if (enabled()) { g_baseline = 0; arm(); } }

/* at start: count a trial start, or give up on a configuration that keeps crashing, or make a fresh install's configuration the baseline */
static int cmdline_has(const char *w) { char b[512] = ""; FILE *f = fopen("/proc/self/cmdline", "rb"); if (!f) return 0; size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); for (size_t i = 0; i < n; i++) if (!b[i]) b[i] = ' '; return strstr(b, w) != NULL; }
void zh_recover_boot(void) {
    /* the service runs a self test before every start (ExecStartPre), so a start counts twice, and a configuration the self test refuses never reaches the
     * daemon at all: both count, and the limit below is in counts (two per start). The self test never starts the probe. */
    static int done; if (done) return; done = 1;       /* once per process (the self test calls this too, on its way) */
    int st = cmdline_has("--selftest");
    if (!enabled() || cmdline_has("--presets")) return;
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    if (file_time(marker)) {
        int b = read_boots(marker) + 1;
        if (b > 7 && file_time(good)) { if (copy_file(good, env_file()) == 0) { unlink(marker); fprintf(stderr, "[ZH] recover: the changed configuration did not stay up through %d starts; the last known good one is back; restarting\n", (b - 1) / 2); fflush(stderr); _exit(75); } }
        else write_marker(marker, b, -2);
        if (!st) { g_baseline = 0; arm(); }
    } else if (!file_time(good) && !st) { g_baseline = 1; arm(); }
}

/* put the last known good configuration back on demand (the caller restarts the daemon) */
int zh_recover_restore(void) {
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    if (!file_time(good)) return -1;
    if (copy_file(good, env_file()) != 0) return -2;
    unlink(marker); return 0;
}
void zh_recover_json(zh_sb_t *sb) {
    char good[400], marker[400]; rpath(good, sizeof good, "env.good"); rpath(marker, sizeof marker, "env.trial");
    zh_sb_printf(sb, "{\"enabled\":%s,\"good\":%s,\"good_time\":%ld,\"on_trial\":%s,\"trial_secs\":%d,\"probe\":", enabled() ? "true" : "false", file_time(good) ? "true" : "false", file_time(good), file_time(marker) ? "true" : "false", secs());
    const char *n = getenv("ZH_RECOVER_NAME"); zh_sb_json_str(sb, (n && *n) ? n : "zchg.org"); zh_sb_printf(sb, "}");
}
