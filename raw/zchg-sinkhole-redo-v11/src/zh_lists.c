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
#include <regex.h>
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
/* Active sets: gravity (global) + custom lists (per group) + regexes          */
/* ========================================================================== */

static zh_set_t g_grav_exact, g_grav_tree;
static zh_set_t g_deny_exact[ZH_MAX_GROUPS], g_deny_tree[ZH_MAX_GROUPS];
static zh_set_t g_allow_exact[ZH_MAX_GROUPS], g_allow_tree[ZH_MAX_GROUPS];
static zh_list_t g_custom[2];            /* indexed by ZH_LIST_DENY / ZH_LIST_ALLOW */

typedef struct { regex_t re; uint8_t groups; uint8_t list; } zh_re_t;
static zh_re_t g_re[ZH_MAX_REGEX];
static size_t g_re_n;

static zh_group_t g_groups[ZH_MAX_GROUPS];
static zh_client_rule_t g_clients[ZH_MAX_CLIENT_RULES];
static size_t g_client_n;

size_t zh_regex_count(void) { return g_re_n; }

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

static int zh_regex_hit(const char *name, int list, int group) {
    for (size_t i = 0; i < g_re_n; i++) {
        if (g_re[i].list != list || !((g_re[i].groups >> group) & 1)) continue;
        if (regexec(&g_re[i].re, name, 0, NULL, 0) == 0) return 1;
    }
    return 0;
}

uint32_t zh_classify(const char *name, size_t len, int group) {
    uint32_t f = 0;
    if (!len) return 0;
    if (group < 0 || group >= ZH_MAX_GROUPS || !g_groups[group].used) group = 0;
    char z[ZH_NAME_MAX];                         /* regexec needs a NUL-terminated string */
    if (g_re_n) { memcpy(z, name, len < sizeof(z) - 1 ? len : sizeof(z) - 1); z[len < sizeof(z) - 1 ? len : sizeof(z) - 1] = '\0'; }
    if (zh_in_sets(&g_allow_exact[group], &g_allow_tree[group], name, len) ||
        (g_re_n && zh_regex_hit(z, ZH_LIST_ALLOW, group))) f |= ZH_F_ALLOW;
    if (zh_in_sets(&g_deny_exact[group], &g_deny_tree[group], name, len) ||
        (g_re_n && zh_regex_hit(z, ZH_LIST_DENY, group))) f |= ZH_F_DENY;
    if (g_groups[group].gravity &&
        (zh_in_sets(&g_grav_exact, &g_grav_tree, name, len))) f |= ZH_F_GRAV;
    return f;
}

/* ========================================================================== */
/* Custom lists                                                               */
/* ========================================================================== */

static void zh_custom_rebuild(void) {
    for (int g = 0; g < ZH_MAX_GROUPS; g++) {
        zh_set_free(&g_deny_exact[g]);  zh_set_free(&g_deny_tree[g]);
        zh_set_free(&g_allow_exact[g]); zh_set_free(&g_allow_tree[g]);
    }
    for (size_t i = 0; i < g_re_n; i++) regfree(&g_re[i].re);
    g_re_n = 0;
    for (int l = 0; l < 2; l++) {
        for (size_t i = 0; i < g_custom[l].n; i++) {
            const zh_entry_t *e = &g_custom[l].v[i];
            if (e->deleted) continue;
            if (e->kind == ZH_K_REGEX) {
                if (g_re_n >= ZH_MAX_REGEX) continue;
                if (regcomp(&g_re[g_re_n].re, e->domain, REG_EXTENDED | REG_NOSUB | REG_ICASE) != 0) continue;
                g_re[g_re_n].groups = e->groups;
                g_re[g_re_n].list = (uint8_t)l;
                g_re_n++;
                continue;
            }
            for (int g = 0; g < ZH_MAX_GROUPS; g++) {
                if (!((e->groups >> g) & 1)) continue;
                zh_set_t *ex = l == ZH_LIST_DENY ? &g_deny_exact[g] : &g_allow_exact[g];
                zh_set_t *tr = l == ZH_LIST_DENY ? &g_deny_tree[g]  : &g_allow_tree[g];
                zh_set_add(e->kind == ZH_K_WILDCARD ? tr : ex, e->domain, strlen(e->domain));
            }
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
            fprintf(f, "F\t%s\t%d\t%d\t%llu\t%u\t%s\t%s\n", l == ZH_LIST_DENY ? "deny" : "allow",
                    e->kind, e->deleted, (unsigned long long)e->mtime_ms, (unsigned)e->groups, e->domain, e->comment);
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

uint8_t zh_groups_parse(const char *csv) {
    if (!csv || !*csv || strcmp(csv, "all") == 0) return 0xFF;
    uint8_t m = 0;
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", csv);
    char *save = NULL;
    for (char *t = strtok_r(buf, ", ", &save); t; t = strtok_r(NULL, ", ", &save)) {
        char *end = NULL;
        long v = strtol(t, &end, 10);
        if (!end || *end || v < 0 || v >= ZH_MAX_GROUPS) return 0;
        m |= (uint8_t)(1u << v);
    }
    return m;
}

/* from_peer: apply last-writer-wins and do not re-trigger a sync push. */
int zh_custom_add(int list, const char *domain, int kind, uint8_t groups, const char *comment,
                  uint64_t mtime_ms, int deleted, int from_peer) {
    if (list != ZH_LIST_DENY && list != ZH_LIST_ALLOW) return -1;
    if (kind < ZH_K_EXACT || kind > ZH_K_REGEX) return -1;
    if (!groups) groups = 0xFF;
    char norm[ZH_NAME_MAX];
    if (kind == ZH_K_REGEX) {
        while (*domain == ' ') domain++;
        size_t n = strlen(domain);
        while (n && domain[n - 1] == ' ') n--;
        if (n == 0 || n > 200) return -1;
        for (size_t i = 0; i < n; i++) if ((unsigned char)domain[i] < 0x20) return -1;
        memcpy(norm, domain, n);
        norm[n] = '\0';
        regex_t probe;
        if (regcomp(&probe, norm, REG_EXTENDED | REG_NOSUB | REG_ICASE) != 0) return -1;
        regfree(&probe);
    } else {
        int wc = 0;
        if (zh_norm_domain(domain, norm, sizeof(norm), &wc) != 0) return -1;
        if (wc) kind = ZH_K_WILDCARD;
    }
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
    e->kind = (uint8_t)kind;
    e->groups = groups;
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
    zh_entry_t *e = zh_custom_find(list, domain);
    if (!e) {
        int wc = 0;
        if (zh_norm_domain(domain, norm, sizeof(norm), &wc) != 0) return -1;
        e = zh_custom_find(list, norm);
    }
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
        char *tok[8] = {0};
        int n = 0;
        for (char *p = strtok_r(line, "\t\r\n", &save); p && n < 8; p = strtok_r(NULL, "\t\r\n", &save)) tok[n++] = p;
        if (n < 6) continue;
        int list = strcmp(tok[1], "allow") == 0 ? ZH_LIST_ALLOW : ZH_LIST_DENY;
        if (strcmp(tok[0], "F") == 0 && n >= 7) {            /* F list kind del mtime groups domain [comment] */
            zh_custom_add(list, tok[6], atoi(tok[2]), (uint8_t)atoi(tok[5]), n >= 8 ? tok[7] : "",
                          strtoull(tok[4], NULL, 10), atoi(tok[3]), 1);
        } else if (strcmp(tok[0], "E") == 0) {               /* legacy v0.1: E list wildcard del mtime domain [comment] */
            zh_custom_add(list, tok[5], atoi(tok[2]) ? ZH_K_WILDCARD : ZH_K_EXACT, 0xFF, n >= 7 ? tok[6] : "",
                          strtoull(tok[4], NULL, 10), atoi(tok[3]), 1);
        }
    }
    free(line);
    fclose(f);
}

/* ========================================================================== */
/* Groups and client rules                                                    */
/* ========================================================================== */

static void zh_groups_defaults(void) {
    memset(g_groups, 0, sizeof(g_groups));
    g_groups[0].used = 1; g_groups[0].blocking = 1; g_groups[0].gravity = 1;
    snprintf(g_groups[0].name, sizeof(g_groups[0].name), "Default");
    g_client_n = 0;
}

static int zh_groups_save(void) {
    char path[300], tmp[310];
    snprintf(path, sizeof(path), "%s/groups.conf", ZH.data_dir);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fputs("# managed by the sinkhole UI/API\n", f);
    for (int i = 0; i < ZH_MAX_GROUPS; i++)
        if (g_groups[i].used) fprintf(f, "group %d %d %d %s\n", i, g_groups[i].blocking, g_groups[i].gravity, g_groups[i].name);
    for (size_t i = 0; i < g_client_n; i++) {
        char a[64];
        zh_addr_str(&g_clients[i].net.net, a, sizeof(a));
        fprintf(f, "client %s/%u %u\n", a, g_clients[i].net.bits, g_clients[i].group);
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    return rename(tmp, path);
}

static void zh_groups_load(void) {
    zh_groups_defaults();
    char path[300];
    snprintf(path, sizeof(path), "%s/groups.conf", ZH.data_dir);
    FILE *f = fopen(path, "r");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        int id, b, g;
        char name[32];
        char cidr[96];
        if (sscanf(line, "group %d %d %d %31[^\n]", &id, &b, &g, name) == 4 && id >= 0 && id < ZH_MAX_GROUPS) {
            g_groups[id].used = 1;
            g_groups[id].blocking = b ? 1 : 0;
            g_groups[id].gravity = g ? 1 : 0;
            snprintf(g_groups[id].name, sizeof(g_groups[id].name), "%s", name);
        } else if (sscanf(line, "client %95s %d", cidr, &id) == 2 && id >= 0 && id < ZH_MAX_GROUPS &&
                   g_client_n < ZH_MAX_CLIENT_RULES) {
            zh_cidr_t c;
            if (zh_cidr_parse(cidr, &c) == 0) { g_clients[g_client_n].net = c; g_clients[g_client_n].group = (uint8_t)id; g_client_n++; }
        }
    }
    free(line);
    fclose(f);
}

const zh_group_t *zh_group_get(int id) {
    return (id >= 0 && id < ZH_MAX_GROUPS && g_groups[id].used) ? &g_groups[id] : NULL;
}

int zh_group_set(int id, const char *name, int blocking, int gravity) {
    if (!name || !*name) return -1;
    for (const char *c = name; *c; c++) if ((unsigned char)*c < 0x20 || *c == '"') return -1;
    if (id < 0) {
        for (int i = 1; i < ZH_MAX_GROUPS; i++) if (!g_groups[i].used) { id = i; break; }
        if (id < 0) return -1;
    }
    if (id >= ZH_MAX_GROUPS) return -1;
    g_groups[id].used = 1;
    g_groups[id].blocking = blocking ? 1 : 0;
    g_groups[id].gravity = gravity ? 1 : 0;
    snprintf(g_groups[id].name, sizeof(g_groups[id].name), "%s", name);
    zh_groups_save();
    return id;
}

int zh_group_delete(int id) {
    if (id <= 0 || id >= ZH_MAX_GROUPS || !g_groups[id].used) return -1;
    g_groups[id].used = 0;
    size_t w = 0;
    for (size_t i = 0; i < g_client_n; i++) if (g_clients[i].group != id) g_clients[w++] = g_clients[i];
    g_client_n = w;
    zh_groups_save();
    return 0;
}

int zh_client_set(const char *cidr, int group) {
    zh_cidr_t c;
    if (zh_cidr_parse(cidr, &c) != 0 || !zh_group_get(group)) return -1;
    for (size_t i = 0; i < g_client_n; i++) {
        if (g_clients[i].net.bits == c.bits && zh_addr_eq(&g_clients[i].net.net, &c.net)) {
            g_clients[i].group = (uint8_t)group;
            return zh_groups_save() == 0 ? 0 : -1;
        }
    }
    if (g_client_n >= ZH_MAX_CLIENT_RULES) return -1;
    g_clients[g_client_n].net = c;
    g_clients[g_client_n].group = (uint8_t)group;
    g_client_n++;
    return zh_groups_save() == 0 ? 0 : -1;
}

int zh_client_delete(const char *cidr) {
    zh_cidr_t c;
    if (zh_cidr_parse(cidr, &c) != 0) return -1;
    for (size_t i = 0; i < g_client_n; i++) {
        if (g_clients[i].net.bits == c.bits && zh_addr_eq(&g_clients[i].net.net, &c.net)) {
            g_clients[i] = g_clients[--g_client_n];
            zh_groups_save();
            return 1;
        }
    }
    return 0;
}

size_t zh_client_count(void) { return g_client_n; }
const zh_client_rule_t *zh_client_get(size_t i) { return i < g_client_n ? &g_clients[i] : NULL; }

int zh_group_of(const zh_addr_t *client) {
    int best = -1, best_bits = -1;
    for (size_t i = 0; i < g_client_n; i++) {
        if (zh_cidr_match(&g_clients[i].net, client) && (int)g_clients[i].net.bits > best_bits &&
            g_groups[g_clients[i].group].used) {
            best = g_clients[i].group;
            best_bits = g_clients[i].net.bits;
        }
    }
    return best < 0 ? 0 : best;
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


/* Parses every list file in lists/ into private sets (safe to run on a worker thread). */
static size_t zh_gravity_build(zh_set_t *ex, zh_set_t *tr) {
    zh_set_init(ex);
    zh_set_init(tr);
    char dir[300];
    snprintf(dir, sizeof(dir), "%s/lists", ZH.data_dir);
    DIR *d = opendir(dir);
    size_t files = 0;
    if (!d) return 0;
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
        while (getline(&line, &cap, f) > 0) zh_gravity_parse_line(line, ex, tr);
        free(line);
        fclose(f);
    }
    closedir(d);
    return files;
}

static void zh_gravity_install(zh_set_t *ex, zh_set_t *tr, size_t files) {
    zh_set_free(&g_grav_exact);
    zh_set_free(&g_grav_tree);
    g_grav_exact = *ex;
    g_grav_tree = *tr;
    ZH.grav_count = g_grav_exact.total + g_grav_tree.total;
    ZH.grav_loaded_at = time(NULL);
    fprintf(stderr, "[ZH] gravity loaded: %zu domains (%zu exact, %zu subtree) from %zu list file(s)\n",
            ZH.grav_count, g_grav_exact.total, g_grav_tree.total, files);
}

int zh_gravity_reload(void) {
    zh_set_t ex, tr;
    size_t files = zh_gravity_build(&ex, &tr);
    zh_gravity_install(&ex, &tr, files);
    return 0;
}

typedef struct { zh_set_t ex, tr; size_t files; } grav_res_t;
static int g_grav_again;

static void grav_run(zh_job_t *j) {
    grav_res_t *r = (grav_res_t *)j->ctx;
    r->files = zh_gravity_build(&r->ex, &r->tr);
}

static void grav_done(zh_job_t *j) {
    grav_res_t *r = (grav_res_t *)j->ctx;
    zh_gravity_install(&r->ex, &r->tr, r->files);
    free(r);
    ZH.grav_reloading = 0;
    if (g_grav_again) { g_grav_again = 0; zh_gravity_reload_async(); }
}

void zh_gravity_reload_async(void) {
    if (ZH.grav_reloading) { g_grav_again = 1; return; }
    if (zh_worker_efd() < 0) { zh_gravity_reload(); return; }
    zh_job_t *j = (zh_job_t *)calloc(1, sizeof(*j));
    grav_res_t *r = (grav_res_t *)calloc(1, sizeof(*r));
    if (!j || !r) { free(j); free(r); zh_gravity_reload(); return; }
    j->run = grav_run;
    j->done = grav_done;
    j->ctx = r;
    ZH.grav_reloading = 1;
    if (zh_worker_submit(j) != 0) { ZH.grav_reloading = 0; free(j); free(r); zh_gravity_reload(); }
}

/* ========================================================================== */
/* Local records (local.hosts) and conditional forwarding (forward.conf)      */
/* ========================================================================== */

typedef struct { char name[ZH_NAME_MAX]; zh_addr_t addr; uint8_t autogen; } zh_local_t;
typedef struct { char zone[ZH_NAME_MAX]; size_t zlen; zh_addr_t addr; uint16_t port; } zh_fwd_t;

static zh_local_t *g_local;
static size_t g_local_n, g_local_cap;
static zh_fwd_t *g_fwd;
static size_t g_fwd_n, g_fwd_cap;

static int zh_local_add(const char *name, const zh_addr_t *a, int autogen) {
    if (g_local_n == g_local_cap) {
        size_t nc = g_local_cap ? g_local_cap * 2 : 64;
        zh_local_t *nv = (zh_local_t *)realloc(g_local, nc * sizeof(*nv));
        if (!nv) return -1;
        g_local = nv;
        g_local_cap = nc;
    }
    snprintf(g_local[g_local_n].name, ZH_NAME_MAX, "%s", name);
    g_local[g_local_n].addr = *a;
    g_local[g_local_n].autogen = (uint8_t)autogen;
    g_local_n++;
    return 0;
}

static int zh_local_valid_name(const char *n) {
    size_t l = strlen(n);
    if (l == 0 || l > 253) return 0;
    for (size_t i = 0; i < l; i++) {
        unsigned char c = (unsigned char)n[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) return 0;
    }
    return n[0] != '.' && n[l - 1] != '.';
}

static int zh_local_save(void) {
    char path[300], tmp[310];
    snprintf(path, sizeof(path), "%s/local.hosts", ZH.data_dir);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fputs("# local DNS records, managed by the sinkhole UI/API (one name per line is fine, several names per line also load)\n", f);
    for (size_t i = 0; i < g_local_n; i++) {
        if (g_local[i].autogen) continue;
        char a[64];
        zh_addr_str(&g_local[i].addr, a, sizeof(a));
        fprintf(f, "%s %s\n", a, g_local[i].name);
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    return rename(tmp, path);
}

int zh_reload_local(void) {
    g_local_n = 0;
    g_fwd_n = 0;
    zh_groups_load();

    /* The node's own name always resolves to the node (like pi.hole). */
    if (ZH.hostname[0] && ZH.self_addr.fam) zh_local_add(ZH.hostname, &ZH.self_addr, 1);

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
            zh_addr_t a;
            if (zh_addr_parse(ipt, &a) != 0) continue;
            for (char *nm = strtok_r(NULL, " \t\r\n", &save); nm; nm = strtok_r(NULL, " \t\r\n", &save)) {
                char low[ZH_NAME_MAX];
                size_t n = strlen(nm);
                if (n == 0 || n >= sizeof(low)) continue;
                for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)nm[i]);
                low[n] = '\0';
                if (n && low[n - 1] == '.') low[n - 1] = '\0';
                if (zh_local_valid_name(low)) zh_local_add(low, &a, 0);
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
            zh_addr_t a; uint16_t port;
            if (zh_hostport_parse(dest, &a, &port, 53) != 0) continue;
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
            r->addr = a;
            r->port = port;
        }
        free(line);
        fclose(f);
    }
    fprintf(stderr, "[ZH] local records: %zu, conditional-forward zones: %zu, groups/client rules loaded\n", g_local_n, g_fwd_n);
    return 0;
}

int zh_local_query(const char *name, int qtype, zh_addr_t *out) {
    int exists = 0;
    for (size_t i = 0; i < g_local_n; i++) {
        if (strcmp(g_local[i].name, name) != 0) continue;
        exists = 1;
        int fam = g_local[i].addr.fam;
        if ((qtype == 1 && fam == 4) || (qtype == 28 && fam == 6) || (qtype == 255 && fam == 4)) {
            *out = g_local[i].addr;
            return 1;
        }
    }
    uint32_t ip;
    if (zh_dhcp_lookup_name(name, &ip)) {
        exists = 1;
        if (qtype == 1 || qtype == 255) {
            memset(out, 0, sizeof(*out));
            out->fam = 4;
            memcpy(out->b, &ip, 4);
            return 1;
        }
    }
    uint8_t ip6[16];
    if (zh_dhcp6_lookup_name(name, ip6)) {
        exists = 1;
        if (qtype == 28 || qtype == 255) {
            memset(out, 0, sizeof(*out));
            out->fam = 6;
            memcpy(out->b, ip6, 16);
            return 1;
        }
    }
    if (qtype == 255) {                           /* ANY with only an AAAA record */
        for (size_t i = 0; i < g_local_n; i++)
            if (strcmp(g_local[i].name, name) == 0) { *out = g_local[i].addr; return 1; }
    }
    return exists ? 0 : -1;
}

int zh_local_ptr(const zh_addr_t *a, char *out, size_t cap) {
    for (size_t i = 0; i < g_local_n; i++)
        if (zh_addr_eq(&g_local[i].addr, a)) { snprintf(out, cap, "%s", g_local[i].name); return 1; }
    if (a->fam == 4) {
        uint32_t ip;
        memcpy(&ip, a->b, 4);
        return zh_dhcp_lookup_ptr(ip, out, cap);
    }
    if (a->fam == 6) return zh_dhcp6_lookup_ptr(a->b, out, cap);
    return 0;
}

int zh_forward_rule(const char *name, zh_addr_t *a, uint16_t *port) {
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
    *a = best->addr;
    *port = best->port;
    return 1;
}

size_t zh_local_count(void) { return g_local_n; }
size_t zh_forward_rule_count(void) { return g_fwd_n; }

int zh_local_entry(size_t i, char *name, size_t ncap, zh_addr_t *a) {
    size_t seen = 0;
    for (size_t k = 0; k < g_local_n; k++) {
        if (g_local[k].autogen) continue;
        if (seen++ == i) { snprintf(name, ncap, "%s", g_local[k].name); *a = g_local[k].addr; return 1; }
    }
    return 0;
}

int zh_local_set(const char *name, const char *ip) {
    char low[ZH_NAME_MAX];
    size_t n = strlen(name);
    if (n == 0 || n >= sizeof(low)) return -1;
    for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)name[i]);
    low[n] = '\0';
    if (!zh_local_valid_name(low)) return -1;
    zh_addr_t a;
    if (zh_addr_parse(ip, &a) != 0) return -1;
    for (size_t i = 0; i < g_local_n; i++) {
        if (!g_local[i].autogen && strcmp(g_local[i].name, low) == 0 && g_local[i].addr.fam == a.fam) {
            g_local[i].addr = a;
            return zh_local_save();
        }
    }
    if (zh_local_add(low, &a, 0) != 0) return -1;
    return zh_local_save();
}

int zh_local_unset(const char *name) {
    size_t w = 0;
    int removed = 0;
    for (size_t i = 0; i < g_local_n; i++) {
        if (!g_local[i].autogen && strcmp(g_local[i].name, name) == 0) { removed++; continue; }
        g_local[w++] = g_local[i];
    }
    g_local_n = w;
    if (removed) zh_local_save();
    return removed;
}

/* ========================================================================== */

int zh_lists_init(void) {
    char dir[300];
    snprintf(dir, sizeof(dir), "%s/lists", ZH.data_dir);
    zh_mkdir_p(dir);
    zh_groups_defaults();
    zh_custom_load();
    zh_reload_local();
    zh_custom_rebuild();
    zh_gravity_reload();
    return 0;
}
