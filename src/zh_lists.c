/*
 * zh_lists.c - blocklist engine.
 *
 * Domains are stored as 64-bit phi-tau hashes (zchg_compute_phi_tau), sharded
 * across the 8 ZCHG strands by the low 3 bits of the hash. A million-domain
 * list therefore costs ~14 MB instead of ~100 MB of strings. With 64-bit
 * hashes the false-positive chance per lookup at 1M entries is ~5e-14.
 *
 * Two kinds of entries, mirrored in separate sets:
 *   exact : matches that exact name only        (hosts-file / plain domain lists)
 *   tree  : matches the name and all subdomains (||domain^ adblock, address=/d/,
 *                                                custom entries with wildcard=1)
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ========================================================================== */
/* Strand-sharded hash set                                                    */
/* ========================================================================== */

static inline uint64_t zh_hname(const char *s, size_t n) {
    uint64_t h = zchg_compute_phi_tau(s, n);
    return h ? h : 1;
}

static inline size_t zh_slot_of(uint64_t h, size_t cap) {
    uint64_t x = h >> 3;                 /* low 3 bits already chose the shard */
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ULL; x ^= x >> 32;
    return (size_t)(x & (cap - 1));
}

void zh_set_init(zh_set_t *s) { memset(s, 0, sizeof(*s)); }

void zh_set_free(zh_set_t *s) {
    for (int i = 0; i < ZCHG_STRAND_COUNT; i++) free(s->sh[i].slots);
    memset(s, 0, sizeof(*s));
}

static int zh_shard_grow(zh_shard_t *sh) {
    size_t ncap = sh->cap ? sh->cap * 2 : 1024;
    uint64_t *ns = (uint64_t *)calloc(ncap, sizeof(uint64_t));
    if (!ns) return -1;
    for (size_t i = 0; i < sh->cap; i++) {
        uint64_t h = sh->slots[i];
        if (!h) continue;
        size_t j = zh_slot_of(h, ncap);
        while (ns[j]) j = (j + 1) & (ncap - 1);
        ns[j] = h;
    }
    free(sh->slots);
    sh->slots = ns;
    sh->cap = ncap;
    return 0;
}

int zh_set_add(zh_set_t *s, const char *name, size_t len) {
    uint64_t h = zh_hname(name, len);
    zh_shard_t *sh = &s->sh[h & 7];
    if ((sh->count + 1) * 10 > sh->cap * 6) {
        if (zh_shard_grow(sh) != 0) return -1;
    }
    size_t j = zh_slot_of(h, sh->cap);
    while (sh->slots[j]) {
        if (sh->slots[j] == h) return 0;
        j = (j + 1) & (sh->cap - 1);
    }
    sh->slots[j] = h;
    sh->count++;
    s->total++;
    return 1;
}

int zh_set_has(const zh_set_t *s, const char *name, size_t len) {
    uint64_t h = zh_hname(name, len);
    const zh_shard_t *sh = &s->sh[h & 7];
    if (!sh->cap) return 0;
    size_t j = zh_slot_of(h, sh->cap);
    while (sh->slots[j]) {
        if (sh->slots[j] == h) return 1;
        j = (j + 1) & (sh->cap - 1);
    }
    return 0;
}

/* ========================================================================== */
/* Active sets                                                                */
/* ========================================================================== */

static zh_set_t g_grav_exact, g_grav_tree;
static zh_set_t g_deny_exact, g_deny_tree;
static zh_set_t g_allow_exact, g_allow_tree;
static zh_list_t g_custom[2];            /* indexed by ZH_LIST_DENY / ZH_LIST_ALLOW */

/* Check name against an exact set and the tree set for the name + each parent. */
static int zh_in_sets(const zh_set_t *exact, const zh_set_t *tree, const char *name, size_t len) {
    if (exact->total && zh_set_has(exact, name, len)) return 1;
    if (!tree->total) return 0;
    const char *p = name;
    size_t rem = len;
    for (;;) {
        if (zh_set_has(tree, p, rem)) return 1;
        const char *dot = memchr(p, '.', rem);
        if (!dot) break;
        rem -= (size_t)(dot - p) + 1;
        p = dot + 1;
        if (rem == 0) break;
    }
    return 0;
}

uint32_t zh_classify(const char *name, size_t len) {
    uint32_t f = 0;
    if (!len) return 0;
    if (zh_in_sets(&g_allow_exact, &g_allow_tree, name, len)) f |= ZH_F_ALLOW;
    if (zh_in_sets(&g_deny_exact, &g_deny_tree, name, len))   f |= ZH_F_DENY;
    if (zh_in_sets(&g_grav_exact, &g_grav_tree, name, len))   f |= ZH_F_GRAV;
    return f;
}

/* ========================================================================== */
/* Custom lists                                                               */
/* ========================================================================== */

static void zh_custom_rebuild(void) {
    zh_set_free(&g_deny_exact);  zh_set_free(&g_deny_tree);
    zh_set_free(&g_allow_exact); zh_set_free(&g_allow_tree);
    for (int l = 0; l < 2; l++) {
        zh_set_t *ex = l == ZH_LIST_DENY ? &g_deny_exact : &g_allow_exact;
        zh_set_t *tr = l == ZH_LIST_DENY ? &g_deny_tree  : &g_allow_tree;
        for (size_t i = 0; i < g_custom[l].n; i++) {
            const zh_entry_t *e = &g_custom[l].v[i];
            if (e->deleted) continue;
            zh_set_add(e->wildcard ? tr : ex, e->domain, strlen(e->domain));
        }
    }
}

static int zh_custom_path(char *out, size_t cap) {
    return snprintf(out, cap, "%s/custom.tsv", ZH.data_dir) < (int)cap ? 0 : -1;
}

static void zh_clean_field(char *dst, size_t cap, const char *src) {
    size_t n = 0;
    for (; src && *src && n + 1 < cap; src++) {
        unsigned char c = (unsigned char)*src;
        dst[n++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;     /* no tabs / newlines in the TSV */
    }
    dst[n] = '\0';
}

static int zh_custom_save(void) {
    char path[300], tmp[310];
    if (zh_custom_path(path, sizeof(path)) != 0) return -1;
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    for (int l = 0; l < 2; l++) {
        for (size_t i = 0; i < g_custom[l].n; i++) {
            const zh_entry_t *e = &g_custom[l].v[i];
            fprintf(f, "E\t%s\t%d\t%d\t%llu\t%s\t%s\n", l == ZH_LIST_DENY ? "deny" : "allow",
                    e->wildcard, e->deleted, (unsigned long long)e->mtime_ms, e->domain, e->comment);
        }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    return rename(tmp, path);
}

static zh_entry_t *zh_custom_find(int list, const char *domain) {
    for (size_t i = 0; i < g_custom[list].n; i++)
        if (strcmp(g_custom[list].v[i].domain, domain) == 0) return &g_custom[list].v[i];
    return NULL;
}

/* from_peer: apply last-writer-wins and do not re-trigger a sync push. */
int zh_custom_add(int list, const char *domain, int wildcard, const char *comment,
                  uint64_t mtime_ms, int deleted, int from_peer) {
    if (list != ZH_LIST_DENY && list != ZH_LIST_ALLOW) return -1;
    char norm[ZH_NAME_MAX];
    int wc = wildcard ? 1 : 0;
    if (zh_norm_domain(domain, norm, sizeof(norm), &wc) != 0) return -1;
    if (!mtime_ms) mtime_ms = zh_wall_ms();

    zh_entry_t *e = zh_custom_find(list, norm);
    if (e) {
        if (from_peer && mtime_ms <= e->mtime_ms) return 0;     /* we already have newer */
        if (mtime_ms <= e->mtime_ms) mtime_ms = e->mtime_ms + 1;
    } else {
        if (g_custom[list].n == g_custom[list].cap) {
            size_t nc = g_custom[list].cap ? g_custom[list].cap * 2 : 64;
            zh_entry_t *nv = (zh_entry_t *)realloc(g_custom[list].v, nc * sizeof(zh_entry_t));
            if (!nv) return -1;
            g_custom[list].v = nv;
            g_custom[list].cap = nc;
        }
        e = &g_custom[list].v[g_custom[list].n++];
        memset(e, 0, sizeof(*e));
        snprintf(e->domain, sizeof(e->domain), "%s", norm);
    }
    e->wildcard = (uint8_t)wc;
    e->deleted = deleted ? 1 : 0;
    e->mtime_ms = mtime_ms;
    zh_clean_field(e->comment, sizeof(e->comment), comment);

    zh_custom_rebuild();
    zh_custom_save();
    if (!from_peer) zh_sync_mark_dirty();
    return 1;
}

int zh_custom_remove(int list, const char *domain) {
    char norm[ZH_NAME_MAX];
    int wc = 0;
    if (zh_norm_domain(domain, norm, sizeof(norm), &wc) != 0) return -1;
    zh_entry_t *e = zh_custom_find(list, norm);
    if (!e || e->deleted) return 0;
    e->deleted = 1;
    e->mtime_ms = zh_wall_ms() > e->mtime_ms ? zh_wall_ms() : e->mtime_ms + 1;
    zh_custom_rebuild();
    zh_custom_save();
    zh_sync_mark_dirty();
    return 1;
}

const zh_list_t *zh_custom_get(int list) {
    return (list == ZH_LIST_DENY || list == ZH_LIST_ALLOW) ? &g_custom[list] : NULL;
}

static void zh_custom_load(void) {
    char path[300];
    if (zh_custom_path(path, sizeof(path)) != 0) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        char *save = NULL;
        char *tok[7] = {0};
        int n = 0;
        for (char *p = strtok_r(line, "\t\r\n", &save); p && n < 7; p = strtok_r(NULL, "\t\r\n", &save)) tok[n++] = p;
        if (n < 6 || strcmp(tok[0], "E") != 0) continue;
        int list = strcmp(tok[1], "allow") == 0 ? ZH_LIST_ALLOW : ZH_LIST_DENY;
        zh_custom_add(list, tok[5], atoi(tok[2]), n >= 7 ? tok[6] : "",
                      strtoull(tok[4], NULL, 10), atoi(tok[3]), 1);
    }
    free(line);
    fclose(f);
}

/* ========================================================================== */
/* Gravity (downloaded lists)                                                 */
/* ========================================================================== */

static int zh_is_ip_token(const char *t) {
    if (strchr(t, ':')) return 1;                               /* IPv6 */
    int dots = 0;
    for (const char *p = t; *p; p++) {
        if (*p == '.') dots++;
        else if (!isdigit((unsigned char)*p)) return 0;
    }
    return dots == 3;
}

static int zh_is_loopish(const char *d) {
    static const char *skip[] = {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
        "ip6-allhosts", "0.0.0.0", NULL };
    for (int i = 0; skip[i]; i++) if (strcmp(d, skip[i]) == 0) return 1;
    return 0;
}

static void zh_gravity_add(zh_set_t *exact, zh_set_t *tree, const char *raw, int is_tree) {
    char norm[ZH_NAME_MAX];
    int wc = 0;
    if (zh_norm_domain(raw, norm, sizeof(norm), &wc) != 0) return;
    if (zh_is_loopish(norm)) return;
    zh_set_add((is_tree || wc) ? tree : exact, norm, strlen(norm));
    (void)exact;
}

static void zh_gravity_parse_line(char *line, zh_set_t *exact, zh_set_t *tree) {
    while (*line == ' ' || *line == '\t') line++;
    if (!*line || *line == '#' || *line == '!' || *line == '[' || *line == '\r' || *line == '\n') return;

    /* strip trailing comment and whitespace */
    for (char *c = line; *c; c++) {
        if (*c == '#' && (c == line || c[-1] == ' ' || c[-1] == '\t')) { *c = '\0'; break; }
    }
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == ' ' || line[n - 1] == '\t' || line[n - 1] == '\r' || line[n - 1] == '\n')) line[--n] = '\0';
    if (!n) return;

    if (line[0] == '@' && line[1] == '@') return;                       /* adblock exceptions */

    if (line[0] == '|' && line[1] == '|') {                             /* ||domain^ */
        char *d = line + 2;
        char *end = d;
        while (*end && *end != '^' && *end != '$' && *end != '/' && *end != '|' &&
               *end != '*' && *end != '?') end++;
        /* accept only "||domain", "||domain^" and "||domain^|"; anything with
         * options ($third-party etc.), paths or wildcards is context specific */
        int ok = (*end == '\0') || (*end == '^' && (end[1] == '\0' || (end[1] == '|' && end[2] == '\0')));
        if (!ok) return;
        *end = '\0';
        zh_gravity_add(exact, tree, d, 1);
        return;
    }

    if (strncmp(line, "address=/", 9) == 0) {                           /* dnsmasq: address=/d/0.0.0.0 */
        char *d = line + 9;
        char *slash = strchr(d, '/');
        if (!slash) return;
        *slash = '\0';
        zh_gravity_add(exact, tree, d, 1);
        return;
    }

    char *save = NULL;
    char *t1 = strtok_r(line, " \t", &save);
    if (!t1) return;
    char *t2 = strtok_r(NULL, " \t", &save);
    if (!t2) {                                                          /* plain domain list */
        if (!zh_is_ip_token(t1)) zh_gravity_add(exact, tree, t1, 0);
        return;
    }
    if (!zh_is_ip_token(t1)) return;                                    /* unknown multi-token format */
    for (char *t = t2; t; t = strtok_r(NULL, " \t", &save)) zh_gravity_add(exact, tree, t, 0);
}

int zh_gravity_reload(void) {
    zh_set_t ex, tr;
    zh_set_init(&ex);
    zh_set_init(&tr);

    char dir[300];
    snprintf(dir, sizeof(dir), "%s/lists", ZH.data_dir);
    DIR *d = opendir(dir);
    size_t files = 0;
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            size_t nl = strlen(de->d_name);
            if (nl < 6 || strcmp(de->d_name + nl - 5, ".list") != 0) continue;
            char path[600];
            snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            FILE *f = fopen(path, "r");
            if (!f) continue;
            files++;
            char *line = NULL;
            size_t cap = 0;
            while (getline(&line, &cap, f) > 0) zh_gravity_parse_line(line, &ex, &tr);
            free(line);
            fclose(f);
        }
        closedir(d);
    }

    zh_set_free(&g_grav_exact);
    zh_set_free(&g_grav_tree);
    g_grav_exact = ex;
    g_grav_tree = tr;
    ZH.grav_count = ex.total + tr.total;
    ZH.grav_loaded_at = time(NULL);
    fprintf(stderr, "[ZH] gravity loaded: %zu domains (%zu exact, %zu subtree) from %zu list file(s)\n",
            ZH.grav_count, ex.total, tr.total, files);
    return 0;
}

/* ========================================================================== */
/* Local records (local.hosts) and conditional forwarding (forward.conf)      */
/* ========================================================================== */

typedef struct { char name[ZH_NAME_MAX]; uint32_t ip; } zh_local_t;
typedef struct { char zone[ZH_NAME_MAX]; size_t zlen; uint32_t ip; uint16_t port; } zh_fwd_t;

static zh_local_t *g_local;
static size_t g_local_n, g_local_cap;
static zh_fwd_t *g_fwd;
static size_t g_fwd_n, g_fwd_cap;

static void zh_local_add(const char *name, uint32_t ip) {
    if (g_local_n == g_local_cap) {
        size_t nc = g_local_cap ? g_local_cap * 2 : 64;
        zh_local_t *nv = (zh_local_t *)realloc(g_local, nc * sizeof(*nv));
        if (!nv) return;
        g_local = nv;
        g_local_cap = nc;
    }
    snprintf(g_local[g_local_n].name, ZH_NAME_MAX, "%s", name);
    g_local[g_local_n].ip = ip;
    g_local_n++;
}

int zh_reload_local(void) {
    g_local_n = 0;
    g_fwd_n = 0;

    /* The node's own name always resolves to the node (like pi.hole). */
    if (ZH.hostname[0] && ZH.srv && ZH.srv->local_ip) zh_local_add(ZH.hostname, ZH.srv->local_ip);

    char path[300];
    snprintf(path, sizeof(path), "%s/local.hosts", ZH.data_dir);
    FILE *f = fopen(path, "r");
    if (f) {
        char *line = NULL;
        size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            char *hash = strchr(line, '#');
            if (hash) *hash = '\0';
            char *save = NULL;
            char *ipt = strtok_r(line, " \t\r\n", &save);
            if (!ipt) continue;
            struct in_addr a;
            if (inet_pton(AF_INET, ipt, &a) != 1) continue;
            for (char *nm = strtok_r(NULL, " \t\r\n", &save); nm; nm = strtok_r(NULL, " \t\r\n", &save)) {
                char low[ZH_NAME_MAX];
                size_t n = strlen(nm);
                if (n == 0 || n >= sizeof(low)) continue;
                for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)nm[i]);
                low[n] = '\0';
                if (n && low[n - 1] == '.') low[n - 1] = '\0';
                zh_local_add(low, a.s_addr);
            }
        }
        free(line);
        fclose(f);
    }

    snprintf(path, sizeof(path), "%s/forward.conf", ZH.data_dir);
    f = fopen(path, "r");
    if (f) {
        char *line = NULL;
        size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            char *hash = strchr(line, '#');
            if (hash) *hash = '\0';
            char *save = NULL;
            char *zone = strtok_r(line, " \t\r\n", &save);
            char *dest = strtok_r(NULL, " \t\r\n", &save);
            if (!zone || !dest) continue;
            uint32_t ip; uint16_t port;
            if (zh_parse_hostport(dest, &ip, &port, 53) != 0) continue;
            if (g_fwd_n == g_fwd_cap) {
                size_t nc = g_fwd_cap ? g_fwd_cap * 2 : 16;
                zh_fwd_t *nv = (zh_fwd_t *)realloc(g_fwd, nc * sizeof(*nv));
                if (!nv) break;
                g_fwd = nv;
                g_fwd_cap = nc;
            }
            zh_fwd_t *r = &g_fwd[g_fwd_n++];
            size_t n = 0;
            for (; zone[n] && n + 1 < sizeof(r->zone); n++) r->zone[n] = (char)tolower((unsigned char)zone[n]);
            while (n && r->zone[n - 1] == '.') n--;
            r->zone[n] = '\0';
            r->zlen = n;
            r->ip = ip;
            r->port = port;
        }
        free(line);
        fclose(f);
    }
    fprintf(stderr, "[ZH] local records: %zu, conditional-forward zones: %zu\n", g_local_n, g_fwd_n);
    return 0;
}

int zh_local_lookup(const char *name, uint32_t *ip_net) {
    for (size_t i = 0; i < g_local_n; i++) {
        if (strcmp(g_local[i].name, name) == 0) { *ip_net = g_local[i].ip; return 1; }
    }
    return 0;
}

int zh_local_ptr(uint32_t ip_net, char *out, size_t cap) {
    for (size_t i = 0; i < g_local_n; i++) {
        if (g_local[i].ip == ip_net) { snprintf(out, cap, "%s", g_local[i].name); return 1; }
    }
    return 0;
}

int zh_forward_rule(const char *name, uint32_t *ip_net, uint16_t *port_host) {
    size_t nl = strlen(name);
    const zh_fwd_t *best = NULL;
    for (size_t i = 0; i < g_fwd_n; i++) {
        const zh_fwd_t *r = &g_fwd[i];
        if (r->zlen == 0 || nl < r->zlen) continue;
        if (strcmp(name + nl - r->zlen, r->zone) != 0) continue;
        if (nl > r->zlen && name[nl - r->zlen - 1] != '.') continue;
        if (!best || r->zlen > best->zlen) best = r;
    }
    if (!best) return 0;
    *ip_net = best->ip;
    *port_host = best->port;
    return 1;
}

size_t zh_local_count(void) { return g_local_n; }
size_t zh_forward_rule_count(void) { return g_fwd_n; }

/* ========================================================================== */

int zh_lists_init(void) {
    char dir[300];
    snprintf(dir, sizeof(dir), "%s/lists", ZH.data_dir);
    zh_mkdir_p(dir);
    zh_custom_load();
    zh_reload_local();
    zh_gravity_reload();
    return 0;
}
