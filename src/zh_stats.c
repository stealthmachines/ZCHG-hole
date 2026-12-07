/*
 * zh_stats.c - counters, 24h history, query log (RAM ring + optional disk log)
 * and bounded top-N tables. Replaces FTL's in-memory query DB / long-term DB.
 *
 * Privacy levels (ZH_PRIVACY):
 *   0  everything recorded
 *   1  client addresses masked to /24 in log and top-clients
 *   2  level 1 + domain names never stored (counters, history, clients only)
 *   3  anonymous: counters and history only, nothing per-query is stored
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

zh_counters_t ZS;

const char *const ZH_QT_NAMES[ZH_QT_SLOTS] = {
    "A", "AAAA", "PTR", "HTTPS", "CNAME", "MX", "TXT", "SRV", "NS", "SOA", "ANY", "OTHER"
};
const char *const ZH_ST_NAMES[ZH_ST_MAX] = {
    "unknown", "forwarded", "cached", "blocked (gravity)", "blocked (denylist)",
    "blocked (CNAME)", "local", "failed", "refused", "special"
};

/* ---- bounded counting table with decay ------------------------------------ */

typedef struct { char *key; uint64_t count; } ctr_ent_t;
typedef struct { ctr_ent_t *e; size_t cap, used; } ctr_t;

#define CTR_CAP 8192u

static size_t ctr_slot(const char *k) {
    uint64_t h = zchg_compute_phi_tau(k, strlen(k));
    h ^= h >> 31; h *= 0x9E3779B97F4A7C15ULL; h ^= h >> 29;
    return (size_t)(h & (CTR_CAP - 1));
}

static void ctr_init(ctr_t *t) {
    t->cap = CTR_CAP;
    t->used = 0;
    t->e = (ctr_ent_t *)calloc(t->cap, sizeof(ctr_ent_t));
}

/* Halve every count and drop what reaches zero: keeps heavy hitters, bounds memory. */
static void ctr_prune(ctr_t *t) {
    ctr_ent_t *old = t->e;
    ctr_ent_t *ne = (ctr_ent_t *)calloc(t->cap, sizeof(ctr_ent_t));
    if (!ne) return;
    t->e = ne;
    t->used = 0;
    for (size_t i = 0; i < t->cap; i++) {
        if (!old[i].key) continue;
        uint64_t c = old[i].count / 2;
        if (c == 0) { free(old[i].key); continue; }
        size_t j = ctr_slot(old[i].key);
        while (ne[j].key) j = (j + 1) & (t->cap - 1);
        ne[j].key = old[i].key;
        ne[j].count = c;
        t->used++;
    }
    free(old);
}

static void ctr_incr(ctr_t *t, const char *key) {
    if (!t->e) return;
    size_t j = ctr_slot(key);
    while (t->e[j].key) {
        if (strcmp(t->e[j].key, key) == 0) { t->e[j].count++; return; }
        j = (j + 1) & (t->cap - 1);
    }
    if (t->used * 4 >= t->cap * 3) {
        ctr_prune(t);
        j = ctr_slot(key);
        while (t->e[j].key) {
            if (strcmp(t->e[j].key, key) == 0) { t->e[j].count++; return; }
            j = (j + 1) & (t->cap - 1);
        }
    }
    char *dup = strdup(key);
    if (!dup) return;
    t->e[j].key = dup;
    t->e[j].count = 1;
    t->used++;
}

static ctr_t g_dom, g_blk, g_cli;

static int cmp_top_desc(const void *a, const void *b) {
    const zh_top_item_t *x = (const zh_top_item_t *)a, *y = (const zh_top_item_t *)b;
    return (y->count > x->count) - (y->count < x->count);
}

size_t zh_top(int kind, zh_top_item_t *out, size_t n) {
    ctr_t *t = kind == ZH_TOP_DOMAINS ? &g_dom : kind == ZH_TOP_BLOCKED ? &g_blk : &g_cli;
    if (!t->e || n == 0) return 0;
    size_t cnt = 0;
    for (size_t i = 0; i < t->cap; i++) {
        if (!t->e[i].key) continue;
        if (cnt < n) {
            snprintf(out[cnt].key, sizeof(out[cnt].key), "%s", t->e[i].key);
            out[cnt].count = t->e[i].count;
            cnt++;
            if (cnt == n) qsort(out, cnt, sizeof(*out), cmp_top_desc);
        } else if (t->e[i].count > out[cnt - 1].count) {
            snprintf(out[cnt - 1].key, sizeof(out[cnt - 1].key), "%s", t->e[i].key);
            out[cnt - 1].count = t->e[i].count;
            qsort(out, cnt, sizeof(*out), cmp_top_desc);
        }
    }
    if (cnt < n) qsort(out, cnt, sizeof(*out), cmp_top_desc);
    return cnt;
}

size_t zh_unique_clients(void) { return g_cli.used; }

/* ---- history -------------------------------------------------------------- */

typedef struct { uint64_t epoch10; uint32_t total, blocked, cached; } hist_t;
static hist_t g_hist[ZH_HIST_SLOTS];

int zh_hist_get(size_t i, uint64_t *epoch10, uint32_t *total, uint32_t *blocked, uint32_t *cached) {
    if (i >= ZH_HIST_SLOTS) return -1;
    *epoch10 = g_hist[i].epoch10;
    *total = g_hist[i].total;
    *blocked = g_hist[i].blocked;
    *cached = g_hist[i].cached;
    return 0;
}

/* ---- query log ------------------------------------------------------------- */

static zh_logent_t g_ring[ZH_QLOG_SIZE];
static uint64_t g_seq;
static FILE *g_qlog;
static time_t g_qlog_flush;
static char g_qlog_path[300];

#define QLOG_ROTATE_BYTES (32L * 1024L * 1024L)

size_t zh_log_count(void) { return g_seq < ZH_QLOG_SIZE ? (size_t)g_seq : ZH_QLOG_SIZE; }

const zh_logent_t *zh_log_get(size_t k) {
    if (k >= zh_log_count()) return NULL;
    return &g_ring[(g_seq - 1 - k) % ZH_QLOG_SIZE];
}

void zh_stats_init(void) {
    memset(&ZS, 0, sizeof(ZS));
    memset(g_hist, 0, sizeof(g_hist));
    ctr_init(&g_dom);
    ctr_init(&g_blk);
    ctr_init(&g_cli);
    if (ZH.qlog_disk && ZH.privacy < 3) {
        snprintf(g_qlog_path, sizeof(g_qlog_path), "%s/queries.log", ZH.data_dir);
        g_qlog = fopen(g_qlog_path, "a");
        if (!g_qlog) fprintf(stderr, "[ZH] cannot open %s: query log stays in RAM only\n", g_qlog_path);
    }
    g_qlog_flush = time(NULL);
}

static int qt_slot(uint16_t t) {
    switch (t) {
        case 1: return 0;   case 28: return 1;  case 12: return 2;  case 65: return 3;
        case 5: return 4;   case 15: return 5;  case 16: return 6;  case 33: return 7;
        case 2: return 8;   case 6: return 9;   case 255: return 10; default: return 11;
    }
}

void zh_stats_record(uint32_t client_net, uint16_t qtype, int status, const char *domain,
                     uint32_t latency_ms, int upstream) {
    if (status < 0 || status >= ZH_ST_MAX) status = ZH_ST_UNKNOWN;

    ZS.total++;
    ZS.by_status[status]++;
    ZS.qtype[qt_slot(qtype)]++;
    switch (status) {
        case ZH_ST_FORWARDED: ZS.forwarded++; break;
        case ZH_ST_CACHED:    ZS.cached++; break;
        case ZH_ST_LOCAL:     ZS.local++; break;
        case ZH_ST_FAILED:    ZS.failed++; break;
        case ZH_ST_REFUSED:   ZS.refused++; break;
        case ZH_ST_SPECIAL:   ZS.special++; break;
        default: break;
    }
    int blocked = ZH_ST_IS_BLOCKED(status);
    if (blocked) ZS.blocked++;

    uint64_t e10 = (uint64_t)time(NULL) / 600;
    hist_t *h = &g_hist[e10 % ZH_HIST_SLOTS];
    if (h->epoch10 != e10) { memset(h, 0, sizeof(*h)); h->epoch10 = e10; }
    h->total++;
    if (blocked) h->blocked++;
    if (status == ZH_ST_CACHED) h->cached++;

    if (ZH.privacy >= 3) return;

    /* masked client for privacy >= 1 */
    uint32_t shown = client_net;
    if (ZH.privacy >= 1) shown = client_net & htonl(0xFFFFFF00u);
    char cbuf[INET_ADDRSTRLEN];
    struct in_addr ca = { .s_addr = shown };
    inet_ntop(AF_INET, &ca, cbuf, sizeof(cbuf));
    ctr_incr(&g_cli, cbuf);

    const char *dom = domain ? domain : "";
    if (ZH.privacy >= 2) dom = "hidden";
    else ctr_incr(blocked ? &g_blk : &g_dom, dom);

    zh_logent_t *e = &g_ring[g_seq % ZH_QLOG_SIZE];
    e->seq = g_seq++;
    e->ts_ms = zh_wall_ms();
    e->client = shown;
    e->qtype = qtype;
    e->status = (uint8_t)status;
    e->upstream = upstream < 0 ? 255 : (uint8_t)upstream;
    e->latency_ms = latency_ms;
    snprintf(e->domain, sizeof(e->domain), "%s", dom);

    if (g_qlog) {
        fprintf(g_qlog, "%llu\t%s\t%u\t%d\t%u\t%s\n", (unsigned long long)e->ts_ms, cbuf,
                (unsigned)qtype, status, (unsigned)latency_ms, e->domain);
    }
}

void zh_stats_tick(void) {
    if (!g_qlog) return;
    time_t now = time(NULL);
    if (now - g_qlog_flush < 10) return;
    g_qlog_flush = now;
    fflush(g_qlog);
    long pos = ftell(g_qlog);
    if (pos > QLOG_ROTATE_BYTES) {
        char old[320];
        fclose(g_qlog);
        snprintf(old, sizeof(old), "%s.1", g_qlog_path);
        rename(g_qlog_path, old);
        g_qlog = fopen(g_qlog_path, "a");
    }
}
