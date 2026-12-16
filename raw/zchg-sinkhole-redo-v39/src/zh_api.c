/*
 * zh_api.c - admin API + dashboard. Runs ONLY on the main thread (the HTTPS
 * acceptor hands requests over via zh_worker_call_main).
 *
 * Public: GET /admin, GET /api/ping. Everything else needs
 *   X-ZH-Token: <token>  or  Authorization: Bearer <token>.
 * Plain HTTP is served only to loopback unless ZH_ADMIN_PLAIN=1; HTTPS always.
 * Bodies are application/x-www-form-urlencoded.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zh_config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern const char zh_dashboard_html[];
extern const unsigned int zh_dashboard_html_len;

#define JSON "application/json; charset=utf-8"

/* ---- auth failure throttle ------------------------------------------------- */
#define AUTH_SLOTS 64
static struct { uint32_t h; int fails; time_t start; } g_auth[AUTH_SLOTS];

static int auth_throttled(uint32_t h) {
    time_t now = time(NULL);
    for (int i = 0; i < AUTH_SLOTS; i++)
        if (g_auth[i].h == h && now - g_auth[i].start < 60 && g_auth[i].fails >= 8) return 1;
    return 0;
}
static void auth_fail(uint32_t h) {
    time_t now = time(NULL);
    int fi = -1;
    for (int i = 0; i < AUTH_SLOTS; i++) {
        if (g_auth[i].h == h) {
            if (now - g_auth[i].start >= 60) { g_auth[i].start = now; g_auth[i].fails = 0; }
            g_auth[i].fails++;
            return;
        }
        if (fi < 0 && (g_auth[i].h == 0 || now - g_auth[i].start >= 60)) fi = i;
    }
    if (fi < 0) fi = (int)(h % AUTH_SLOTS);
    g_auth[fi].h = h; g_auth[fi].start = now; g_auth[fi].fails = 1;
}

/* ---- helpers ---------------------------------------------------------------- */

static void respond(zh_resp_t *r, int status, zh_sb_t *sb) {
    r->status = status;
    r->ctype = JSON;
    r->body = sb->p ? sb->p : strdup("");
    r->len = sb->p ? sb->len : 0;
    r->static_body = 0;
    sb->p = NULL;
}

static void msg(zh_resp_t *r, int status, const char *m) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"ok\":%s,\"message\":", status < 300 ? "true" : "false");
    zh_sb_json_str(&sb, m);
    zh_sb_printf(&sb, "}");
    respond(r, status, &sb);
}

static int url_decode(const char *in, size_t n, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        if (c == '+') c = ' ';
        else if (c == '%' && i + 2 < n + 0 && isxdigit((unsigned char)in[i + 1]) && isxdigit((unsigned char)in[i + 2])) {
            char hex[3] = { in[i + 1], in[i + 2], 0 };
            c = (char)strtol(hex, NULL, 16);
            i += 2;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = c;
    }
    out[o] = '\0';
    return 0;
}

static int form_get(const char *s, const char *key, char *out, size_t cap) {
    size_t kl = strlen(key);
    out[0] = '\0';
    while (s && *s) {
        const char *amp = strchr(s, '&');
        size_t seg = amp ? (size_t)(amp - s) : strlen(s);
        if (seg > kl && strncmp(s, key, kl) == 0 && s[kl] == '=')
            return url_decode(s + kl + 1, seg - kl - 1, out, cap) == 0 ? 1 : -1;
        s = amp ? amp + 1 : NULL;
    }
    return 0;
}

static const char *kind_name(int k) { return k == ZH_K_REGEX ? "regex" : k == ZH_K_WILDCARD ? "wildcard" : "exact"; }

/* ---- endpoints ---------------------------------------------------------------- */

static void ep_summary(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    size_t ce, cc; uint64_t ch, cm;
    zh_cache_stats(&ce, &cc, &ch, &cm);
    double pct = ZS.total ? 100.0 * (double)ZS.blocked / (double)ZS.total : 0.0;
    zh_sb_printf(&sb,
        "{\"version\":\"%s\",\"uptime_sec\":%lld,\"blocking\":%s,\"disabled_until\":%lld,"
        "\"total\":%llu,\"blocked\":%llu,\"blocked_pct\":%.2f,\"cached\":%llu,\"forwarded\":%llu,"
        "\"failed\":%llu,\"local\":%llu,\"special\":%llu,\"refused\":%llu,\"rate_limited\":%llu,"
        "\"unique_clients\":%zu,\"gravity_domains\":%zu,\"gravity_reloading\":%s,\"custom_deny\":%zu,\"custom_allow\":%zu,"
        "\"regex\":%zu,\"local_records\":%zu,\"forward_zones\":%zu,\"privacy\":%d,\"restored_queries\":%zu,"
        "\"dhcp\":%s,\"dhcp6\":%s,\"block_mode\":\"%s\","
        "\"cache\":{\"entries\":%zu,\"capacity\":%zu,\"hits\":%llu,\"misses\":%llu},",
        ZH_VERSION, (long long)(time(NULL) - ZH.started_at), zh_blocking_active() ? "true" : "false",
        (long long)ZH.blocking_disabled_until, (unsigned long long)ZS.total, (unsigned long long)ZS.blocked, pct,
        (unsigned long long)ZS.cached, (unsigned long long)ZS.forwarded, (unsigned long long)ZS.failed,
        (unsigned long long)ZS.local, (unsigned long long)ZS.special, (unsigned long long)ZS.refused,
        (unsigned long long)ZS.rate_limited, zh_unique_clients(), ZH.grav_count, ZH.grav_reloading ? "true" : "false",
        zh_custom_get(ZH_LIST_DENY)->n, zh_custom_get(ZH_LIST_ALLOW)->n, zh_regex_count(), zh_local_count(),
        zh_forward_rule_count(), ZH.privacy, zh_replayed(), zh_dhcp_enabled() ? "true" : "false", zh_dhcp6_enabled() ? "true" : "false",
        ZH.block_mode == ZH_BLOCK_NXDOMAIN ? "nxdomain" : ZH.block_mode == ZH_BLOCK_IP ? "ip" : "null",
        ce, cc, (unsigned long long)ch, (unsigned long long)cm);
    zh_sb_printf(&sb, "\"query_types\":{");
    for (int i = 0; i < ZH_QT_SLOTS; i++) zh_sb_printf(&sb, "%s\"%s\":%llu", i ? "," : "", ZH_QT_NAMES[i], (unsigned long long)ZS.qtype[i]);
    zh_sb_printf(&sb, "},\"statuses\":{");
    for (int i = 1; i < ZH_ST_MAX; i++) {
        zh_sb_printf(&sb, "%s", i > 1 ? "," : "");
        zh_sb_json_str(&sb, ZH_ST_NAMES[i]);
        zh_sb_printf(&sb, ":%llu", (unsigned long long)ZS.by_status[i]);
    }
    zh_sb_printf(&sb, "}}");
    respond(r, 200, &sb);
}

static void ep_history(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    uint64_t cur = (uint64_t)time(NULL) / 600;
    zh_sb_printf(&sb, "{\"bucket_seconds\":600,\"slots\":[");
    for (uint64_t e = cur - (ZH_HIST_SLOTS - 1); e <= cur; e++) {
        uint64_t ep; uint32_t t, b, c;
        zh_hist_get((size_t)(e % ZH_HIST_SLOTS), &ep, &t, &b, &c);
        if (ep != e) t = b = c = 0;
        zh_sb_printf(&sb, "%s[%llu,%u,%u,%u]", e == cur - (ZH_HIST_SLOTS - 1) ? "" : ",", (unsigned long long)(e * 600), t, b, c);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_longterm(const char *qs, zh_resp_t *r) {
    char v[16];
    size_t days = 30;
    if (form_get(qs, "days", v, sizeof(v)) == 1) days = (size_t)atoi(v);
    if (days < 1 || days > 366) days = 30;
    uint64_t ep[366], vals[366][4];
    size_t n = zh_longterm_days(days, ep, vals, 366);
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"days\":[");
    for (size_t i = 0; i < n; i++)
        zh_sb_printf(&sb, "%s[%llu,%llu,%llu,%llu,%llu]", i ? "," : "", (unsigned long long)ep[i], (unsigned long long)vals[i][0],
                     (unsigned long long)vals[i][1], (unsigned long long)vals[i][2], (unsigned long long)vals[i][3]);
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_queries(const char *qs, zh_resp_t *r) {
    char v[64], cf[64] = "", df[128] = "";
    long limit = node A, before = -1;
    int sf = -1, gf = -1;
    if (form_get(qs, "limit", v, sizeof(v)) == 1) limit = strtol(v, NULL, 10);
    if (limit < 1) limit = 1;
    if (limit > 1000) limit = 1000;
    if (form_get(qs, "status", v, sizeof(v)) == 1 && v[0]) sf = atoi(v);
    if (form_get(qs, "group", v, sizeof(v)) == 1 && v[0]) gf = atoi(v);
    if (form_get(qs, "before", v, sizeof(v)) == 1 && v[0]) before = strtol(v, NULL, 10);
    form_get(qs, "client", cf, sizeof(cf));
    form_get(qs, "domain", df, sizeof(df));
    for (char *c = df; *c; c++) *c = (char)tolower((unsigned char)*c);

    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"total_logged\":%zu,\"queries\":[", zh_log_count());
    int first = 1;
    long emitted = 0;
    for (size_t k = 0; k < zh_log_count() && emitted < limit; k++) {
        const zh_logent_t *e = zh_log_get(k);
        if (!e) break;
        if (before >= 0 && (long)e->seq >= before) continue;
        if (sf >= 0 && e->status != sf) continue;
        if (gf >= 0 && e->group != gf) continue;
        char cb[64];
        zh_addr_str(&e->client, cb, sizeof(cb));
        if (cf[0] && strcmp(cf, cb) != 0) continue;
        if (df[0] && !strstr(e->domain, df)) continue;
        zh_sb_printf(&sb, "%s{\"seq\":%llu,\"ts\":%llu,\"client\":", first ? "" : ",", (unsigned long long)e->seq, (unsigned long long)e->ts_ms);
        zh_sb_json_str(&sb, cb);
        zh_sb_printf(&sb, ",\"type\":%u,\"status\":%u,\"group\":%u,\"latency_ms\":%u,\"upstream\":%d,\"domain\":",
                     (unsigned)e->qtype, (unsigned)e->status, (unsigned)e->group, (unsigned)e->latency_ms,
                     e->upstream == 255 ? -1 : (int)e->upstream);
        zh_sb_json_str(&sb, e->domain);
        zh_sb_printf(&sb, "}");
        first = 0;
        emitted++;
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_top(const char *qs, zh_resp_t *r) {
    char v[32];
    int kind = ZH_TOP_DOMAINS;
    long n = 10;
    if (form_get(qs, "kind", v, sizeof(v)) == 1) {
        if (strcmp(v, "blocked") == 0) kind = ZH_TOP_BLOCKED;
        else if (strcmp(v, "clients") == 0) kind = ZH_TOP_CLIENTS;
    }
    if (form_get(qs, "n", v, sizeof(v)) == 1) n = strtol(v, NULL, 10);
    if (n < 1) n = 1;
    if (n > node A) n = 100;
    zh_top_item_t *items = (zh_top_item_t *)calloc((size_t)n, sizeof(*items));
    if (!items) { msg(r, 500, "out of memory"); return; }
    size_t cnt = zh_top(kind, items, (size_t)n);
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"top\":[");
    for (size_t i = 0; i < cnt; i++) {
        zh_sb_printf(&sb, "%s{\"key\":", i ? "," : "");
        zh_sb_json_str(&sb, items[i].key);
        zh_sb_printf(&sb, ",\"count\":%llu}", (unsigned long long)items[i].count);
    }
    zh_sb_printf(&sb, "]}");
    free(items);
    respond(r, 200, &sb);
}

static void ep_lists(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{");
    for (int l = 0; l < 2; l++) {
        const zh_list_t *lst = zh_custom_get(l == 0 ? ZH_LIST_DENY : ZH_LIST_ALLOW);
        zh_sb_printf(&sb, "%s\"%s\":[", l ? "," : "", l == 0 ? "deny" : "allow");
        int first = 1;
        for (size_t i = 0; i < lst->n; i++) {
            const zh_entry_t *e = &lst->v[i];
            if (e->deleted) continue;
            zh_sb_printf(&sb, "%s{\"domain\":", first ? "" : ",");
            zh_sb_json_str(&sb, e->domain);
            zh_sb_printf(&sb, ",\"kind\":\"%s\",\"wildcard\":%s,\"groups\":%u,\"mtime\":%llu,\"comment\":", kind_name(e->kind),
                         e->kind == ZH_K_WILDCARD ? "true" : "false", (unsigned)e->groups, (unsigned long long)e->mtime_ms);
            zh_sb_json_str(&sb, e->comment);
            zh_sb_printf(&sb, "}");
            first = 0;
        }
        zh_sb_printf(&sb, "]");
    }
    zh_sb_printf(&sb, "}");
    respond(r, 200, &sb);
}

static void ep_lists_change(const char *body, int del, zh_resp_t *r) {
    char list[16], domain[ZH_NAME_MAX], kind[16], wc[8], comment[ZH_COMMENT_MAX], groups[64];
    form_get(body, "list", list, sizeof(list));
    form_get(body, "domain", domain, sizeof(domain));
    form_get(body, "kind", kind, sizeof(kind));
    form_get(body, "wildcard", wc, sizeof(wc));
    form_get(body, "comment", comment, sizeof(comment));
    form_get(body, "groups", groups, sizeof(groups));
    int which = strcmp(list, "allow") == 0 ? ZH_LIST_ALLOW : strcmp(list, "deny") == 0 ? ZH_LIST_DENY : -1;
    if (which < 0 || !domain[0]) { msg(r, 400, "need list=allow|deny and domain=..."); return; }
    int k = strcmp(kind, "regex") == 0 ? ZH_K_REGEX : (strcmp(kind, "wildcard") == 0 || wc[0] == '1' || strcmp(wc, "true") == 0) ? ZH_K_WILDCARD : ZH_K_EXACT;
    uint8_t mask = zh_groups_parse(groups);
    if (!mask) { msg(r, 400, "invalid groups"); return; }
    int rc = del ? zh_custom_remove(which, domain) : zh_custom_add(which, domain, k, mask, comment, 0, 0, 0);
    if (rc < 0) msg(r, 400, k == ZH_K_REGEX ? "invalid regular expression (POSIX extended syntax)" : "invalid domain");
    else msg(r, 200, del ? (rc ? "removed" : "not found") : "saved");
}

static void ep_blocking(const char *body, zh_resp_t *r) {
    char en[8], mins[16];
    form_get(body, "enabled", en, sizeof(en));
    form_get(body, "minutes", mins, sizeof(mins));
    if (!en[0]) { msg(r, 400, "need enabled=0|1"); return; }
    if (en[0] == '1') { ZH.blocking_enabled = 1; ZH.blocking_disabled_until = 0; }
    else {
        ZH.blocking_enabled = 0;
        long m = strtol(mins, NULL, 10);
        ZH.blocking_disabled_until = (m > 0 && m <= 1440) ? time(NULL) + m * 60 : 0;
    }
    msg(r, 200, ZH.blocking_enabled ? "blocking enabled" : "blocking disabled");
}

static void ep_upstreams(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    /* Must cover every ZH_UP_* value: "hdgl" was missing, so listing an
     * hdgl:// upstream (the HA/mesh setup) read past the array and crashed
     * the whole daemon the moment the dashboard opened. */
    static const char *pn[] = { "udp", "tcp", "dot", "doh", "hdgl" };
    zh_sb_printf(&sb, "{\"upstreams\":[");
    for (int i = 0; i < ZH.up_count; i++) {
        zh_sb_printf(&sb, "%s{\"address\":", i ? "," : "");
        zh_sb_json_str(&sb, ZH.up[i].label);
        zh_sb_printf(&sb, ",\"proto\":\"%s\",\"authenticated\":%s,\"rtt_ema_ms\":%.2f,\"sent\":%llu,\"ok\":%llu,\"failed\":%llu}",
                     (unsigned)ZH.up[i].proto < sizeof(pn) / sizeof(pn[0]) ? pn[ZH.up[i].proto] : "?", ZH.up[i].authenticated ? "true" : "false", ZH.up[i].ema,
                     (unsigned long long)ZH.up[i].sent, (unsigned long long)ZH.up[i].ok, (unsigned long long)ZH.up[i].fail);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_peers(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"sync_interval\":%d,\"last_push\":%lld,\"pushed\":%llu,\"applied\":%llu,\"peers\":[", ZH.sync_interval,
                 (long long)ZH.sync_last_push, (unsigned long long)ZH.sync_pushed, (unsigned long long)ZH.sync_applied);
    for (int i = 0; i < ZH.peer_count; i++) {
        char b[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &ZH.peers[i], b, sizeof(b));
        zh_sb_printf(&sb, "%s", i ? "," : "");
        zh_sb_json_str(&sb, b);
    }
    zh_sb_printf(&sb, "],\"pipe\":");
    zh_pipe_json(&sb);
    zh_sb_printf(&sb, "}");
    respond(r, 200, &sb);
}

static void ep_gravity(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"domains\":%zu,\"loaded_at\":%lld,\"updating\":%s,\"reloading\":%s,\"last_run\":%ld,\"last_rc\":%d,\"interval_hours\":%d}",
                 ZH.grav_count, (long long)ZH.grav_loaded_at, ZH.grav_updating ? "true" : "false",
                 ZH.grav_reloading ? "true" : "false", zh_gravity_last_run(), zh_gravity_last_rc(), ZH.grav_interval_h);
    respond(r, 200, &sb);
}

/* adlists.txt editing */
static int adlists_path(char *p, size_t cap) { return snprintf(p, cap, "%s/adlists.txt", ZH.data_dir) < (int)cap ? 0 : -1; }

static void ep_adlists(zh_resp_t *r) {
    char p[300];
    adlists_path(p, sizeof(p));
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"adlists\":[");
    FILE *f = fopen(p, "r");
    int first = 1;
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            size_t n = strcspn(line, "\r\n#");
            while (n && (line[n - 1] == ' ' || line[n - 1] == '\t')) n--;
            line[n] = '\0';
            if (!n) continue;
            zh_sb_printf(&sb, "%s", first ? "" : ",");
            zh_sb_json_str(&sb, line);
            first = 0;
        }
        fclose(f);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_adlist_change(const char *body, int del, zh_resp_t *r) {
    char url[400];
    form_get(body, "url", url, sizeof(url));
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) { msg(r, 400, "url must start with http:// or https://"); return; }
    for (const char *c = url; *c; c++) if ((unsigned char)*c <= 0x20 || *c == '#' || *c == '"') { msg(r, 400, "invalid characters in url"); return; }
    char p[300], t[310];
    adlists_path(p, sizeof(p));
    snprintf(t, sizeof(t), "%s.tmp", p);
    FILE *in = fopen(p, "r"), *out = fopen(t, "w");
    if (!out) { if (in) fclose(in); msg(r, 500, "cannot write adlists"); return; }
    int found = 0;
    char line[512];
    while (in && fgets(line, sizeof(line), in)) {
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%s", line);
        size_t n = strcspn(tmp, "\r\n#");
        while (n && (tmp[n - 1] == ' ' || tmp[n - 1] == '\t')) n--;
        tmp[n] = '\0';
        if (strcmp(tmp, url) == 0) { found = 1; if (del) continue; }
        fputs(line, out);
    }
    if (in) fclose(in);
    if (!del && !found) fprintf(out, "%s\n", url);
    fclose(out);
    rename(t, p);
    msg(r, 200, del ? (found ? "removed" : "not found") : (found ? "already present" : "added (run a gravity update to fetch it)"));
}

static void ep_cache(zh_resp_t *r) {
    size_t ce, cc; uint64_t ch, cm;
    zh_cache_stats(&ce, &cc, &ch, &cm);
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"entries\":%zu,\"capacity\":%zu,\"hits\":%llu,\"misses\":%llu}", ce, cc, (unsigned long long)ch, (unsigned long long)cm);
    respond(r, 200, &sb);
}

static void ep_lookup(const char *qs, zh_resp_t *r) {
    char d[ZH_NAME_MAX] = "", norm[ZH_NAME_MAX], gs[8];
    form_get(qs, "domain", d, sizeof(d));
    form_get(qs, "group", gs, sizeof(gs));
    int wc = 0;
    if (zh_norm_domain(d, norm, sizeof(norm), &wc) != 0) { msg(r, 400, "invalid domain"); return; }
    int g = atoi(gs);
    uint32_t f = zh_classify(norm, strlen(norm), g);
    zh_addr_t la;
    int local = zh_local_query(norm, 1, &la) >= 0;
    const char *verdict = (f & ZH_F_ALLOW) ? "allowed" : (f & ZH_F_DENY) ? "blocked (denylist)" :
                          (f & ZH_F_GRAV) ? "blocked (gravity)" : local ? "local record" : "not listed";
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"domain\":");
    zh_sb_json_str(&sb, norm);
    zh_sb_printf(&sb, ",\"allow\":%s,\"deny\":%s,\"gravity\":%s,\"local\":%s,\"verdict\":", (f & ZH_F_ALLOW) ? "true" : "false",
                 (f & ZH_F_DENY) ? "true" : "false", (f & ZH_F_GRAV) ? "true" : "false", local ? "true" : "false");
    zh_sb_json_str(&sb, verdict);
    zh_sb_printf(&sb, "}");
    respond(r, 200, &sb);
}

static void ep_groups(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"groups\":[");
    int first = 1;
    for (int i = 0; i < ZH_MAX_GROUPS; i++) {
        const zh_group_t *g = zh_group_get(i);
        if (!g) continue;
        zh_sb_printf(&sb, "%s{\"id\":%d,\"blocking\":%s,\"gravity\":%s,\"name\":", first ? "" : ",", i, g->blocking ? "true" : "false", g->gravity ? "true" : "false");
        zh_sb_json_str(&sb, g->name);
        zh_sb_printf(&sb, "}");
        first = 0;
    }
    zh_sb_printf(&sb, "],\"clients\":[");
    for (size_t i = 0; i < zh_client_count(); i++) {
        const zh_client_rule_t *c = zh_client_get(i);
        char a[64], cidr[96];
        zh_addr_str(&c->net.net, a, sizeof(a));
        snprintf(cidr, sizeof(cidr), "%s/%u", a, c->net.bits);
        zh_sb_printf(&sb, "%s{\"cidr\":", i ? "," : "");
        zh_sb_json_str(&sb, cidr);
        zh_sb_printf(&sb, ",\"group\":%u}", c->group);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_group_change(const char *body, const char *route, zh_resp_t *r) {
    char id[8], name[64], bl[8], gr[8], cidr[96];
    form_get(body, "id", id, sizeof(id)); form_get(body, "name", name, sizeof(name));
    form_get(body, "blocking", bl, sizeof(bl)); form_get(body, "gravity", gr, sizeof(gr)); form_get(body, "cidr", cidr, sizeof(cidr));
    int rc = -1;
    if (strcmp(route, "/api/groups") == 0) rc = zh_group_set(id[0] ? atoi(id) : -1, name, bl[0] != '0', gr[0] != '0');
    else if (strcmp(route, "/api/groups/delete") == 0) rc = zh_group_delete(atoi(id));
    else if (strcmp(route, "/api/clients") == 0) rc = zh_client_set(cidr, atoi(id));
    else if (strcmp(route, "/api/clients/delete") == 0) rc = zh_client_delete(cidr) >= 0 ? 0 : -1;
    if (rc < 0) msg(r, 400, "invalid request (check name/id/cidr; group 0 cannot be deleted)");
    else msg(r, 200, "saved");
}

static void ep_local(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"records\":[");
    char n[ZH_NAME_MAX], a[64];
    zh_addr_t ad;
    for (size_t i = 0; zh_local_entry(i, n, sizeof(n), &ad); i++) {
        zh_addr_str(&ad, a, sizeof(a));
        zh_sb_printf(&sb, "%s{\"name\":", i ? "," : "");
        zh_sb_json_str(&sb, n);
        zh_sb_printf(&sb, ",\"ip\":");
        zh_sb_json_str(&sb, a);
        zh_sb_printf(&sb, "}");
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_dhcp(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{");
    zh_dhcp_info(&sb);
    zh_sb_printf(&sb, ",\"leases\":[");
    time_t now = time(NULL);
    int first = 1;
    for (size_t i = 0; i < zh_dhcp_lease_count(); i++) {
        const zh_lease_t *l = zh_dhcp_lease_get(i);
        if (l->state == 3 || l->deleted) continue;
        char m[18], ip[INET_ADDRSTRLEN];
        zh_mac_str(l->mac, m);
        inet_ntop(AF_INET, &l->ip, ip, sizeof(ip));
        zh_sb_printf(&sb, "%s{\"mac\":\"%s\",\"ip\":\"%s\",\"static\":%s,\"state\":%u,\"expires_in\":%lld,\"host\":", first ? "" : ",", m, ip,
                     l->is_static ? "true" : "false", l->state, l->is_static ? 0LL : (long long)(l->expires - now));
        zh_sb_json_str(&sb, l->host);
        zh_sb_printf(&sb, "}");
        first = 0;
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static void ep_dhcp6(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{");
    zh_dhcp6_info(&sb);
    zh_sb_printf(&sb, ",\"leases\":[");
    time_t now = time(NULL);
    int first = 1;
    for (size_t i = 0; i < zh_dhcp6_lease_count(); i++) {
        const zh_lease6_t *l = zh_dhcp6_lease_get(i);
        if (l->state == 3 || l->deleted) continue;
        char dh[2 * ZH_DUID_MAX + 1], ip[INET6_ADDRSTRLEN];
        zh_hex_str(l->duid, l->duid_len, dh, sizeof(dh));
        inet_ntop(AF_INET6, l->ip, ip, sizeof(ip));
        zh_sb_printf(&sb, "%s{\"duid\":\"%s\",\"iaid\":%u,\"ip\":\"%s\",\"static\":%s,\"state\":%u,\"expires_in\":%lld,\"host\":",
                     first ? "" : ",", dh, (unsigned)l->iaid, ip,
                     l->is_static ? "true" : "false", l->state, l->is_static ? 0LL : (long long)(l->expires - now));
        zh_sb_json_str(&sb, l->host);
        zh_sb_printf(&sb, "}");
        first = 0;
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, &sb);
}

static const char *g_check_body;
static const char *check_get(const char *k) {            /* a proposed value if the body has one, else what the running daemon has */
    static char val[8][300]; static int slot; char *v = val[slot++ & 7];
    if (g_check_body && form_get(g_check_body, k, v, 300) == 1) return v;
    return getenv(k);
}
static void ep_presets_check(const char *body, zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb); g_check_body = body; zh_presets_check_json(&sb, check_get); g_check_body = NULL; respond(r, 200, &sb);
}
static void ep_presets_suggest(const char *body, zh_resp_t *r) {
    char t[64]; int tg[9] = { 0 }; form_get(body, "t", t, sizeof t);
    const char *c = t; for (int i = 0; i < 9 && *c; i++) { int v = atoi(c); tg[i] = v < 0 ? 0 : v > 3 ? 3 : v; while (*c && *c != ',') c++; if (*c == ',') c++; }
    zh_sb_t sb; zh_sb_init(&sb); int safe = !(form_get(body, "exp", t, sizeof t) == 1 && t[0] == '1'); zh_presets_filter(safe); zh_presets_suggest_json(&sb, tg, safe); zh_presets_filter(0); respond(r, 200, &sb);
}
static void ep_presets_repair(const char *body, zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb); g_check_body = body; zh_presets_repair_json(&sb, check_get); g_check_body = NULL; respond(r, 200, &sb);
}
static void ep_presets_invent(const char *body, zh_resp_t *r) {
    char t[64] = "", sd[24] = ""; int tg[9] = { 0 }; form_get(body, "t", t, sizeof t); form_get(body, "seed", sd, sizeof sd);
    const char *c = t; for (int i = 0; i < 9 && *c; i++) { int v = atoi(c); tg[i] = v < 0 ? 0 : v > 3 ? 3 : v; while (*c && *c != ',') c++; if (*c == ',') c++; }
    zh_sb_t sb; zh_sb_init(&sb); zh_presets_filter(1); zh_presets_invent_json(&sb, sd[0] ? (unsigned)strtoul(sd, NULL, 10) : (unsigned)time(NULL), tg); zh_presets_filter(0); respond(r, 200, &sb);
}
static void ep_presets_gamut(const char *qs, zh_resp_t *r) { zh_sb_t sb; zh_sb_init(&sb); int safe = qs && strstr(qs, "safe=1") != NULL; zh_presets_filter(safe); zh_presets_gamut_json(&sb, safe); zh_presets_filter(0); respond(r, 200, &sb); }
static void ep_presets_apply(const char *body, zh_resp_t *r) {
    char id[40] = "", ex[8] = ""; form_get(body, "id", id, sizeof id); form_get(body, "exp", ex, sizeof ex);
    zh_sb_t sb; zh_sb_init(&sb); g_check_body = body; zh_presets_apply_json(&sb, check_get, id, ex[0] == '1'); g_check_body = NULL; respond(r, 200, &sb);
}
static void ep_recover_get(zh_resp_t *r) { zh_sb_t sb; zh_sb_init(&sb); zh_recover_json(&sb); respond(r, 200, &sb); }
static void ep_presets(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_presets_json(&sb);
    respond(r, 200, &sb);
}

static void ep_config(zh_resp_t *r) {
    zh_sb_t sb; zh_sb_init(&sb);
    zh_config_json(&sb);
    respond(r, 200, &sb);
}

/* POST body: key=<ENV_VAR_NAME>&value=<new value>. Validates the key against
 * the settings registry, persists to ZH_ENV_FILE, live-applies it into the
 * running daemon when safe, and reports whether a restart is still needed. */
static void ep_config_set(const char *body, zh_resp_t *r) {
    char key[64], value[1024];
    form_get(body, "key", key, sizeof(key));
    form_get(body, "value", value, sizeof(value));
    if (!key[0]) { msg(r, 400, "missing 'key'"); return; }
    int restart_required = 0;
    if (zh_config_set(key, value, &restart_required) != 0) { msg(r, 404, "unknown setting"); return; }
    zh_sb_t sb; zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"ok\":true,\"restart_required\":%s,\"message\":", restart_required ? "true" : "false");
    zh_sb_json_str(&sb, restart_required ? "saved - restart required to take effect" : "saved and applied");
    zh_sb_printf(&sb, "}");
    respond(r, 200, &sb);
}

/* ---- dispatch -------------------------------------------------------------------- */

int zh_api_handle(const char *method, const char *path, const char *body, size_t body_len,
                  const char *token, const zh_addr_t *peer, int via_tls, zh_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    int is_admin_page = strcmp(path, "/admin") == 0 || strcmp(path, "/admin/") == 0;
    if (!is_admin_page && strncmp(path, "/api/", 5) != 0) return 0;

    if (!via_tls) {                                   /* plain HTTP policy */
        int allowed = ZH.admin_plain == 1 || (ZH.admin_plain == 2 && zh_addr_is_loopback(peer));
        if (!allowed) { msg(resp, 403, ZH.admin_tls_port ? "use HTTPS on the admin TLS port" : "plain HTTP admin is disabled"); return 1; }
    }
    if (is_admin_page) {
        resp->status = 200;
        resp->ctype = "text/html; charset=utf-8";
        resp->body = (char *)zh_dashboard_html;
        resp->len = zh_dashboard_html_len;
        resp->static_body = 1;
        return 1;
    }
    if (strcmp(path, "/api/ping") == 0) { msg(resp, 200, "pong"); return 1; }

    char route[128];
    const char *qmark = strchr(path, '?');
    size_t rl = qmark ? (size_t)(qmark - path) : strlen(path);
    if (rl >= sizeof(route)) { msg(resp, 414, "path too long"); return 1; }
    memcpy(route, path, rl);
    route[rl] = '\0';
    const char *qs = qmark ? qmark + 1 : "";

    uint32_t ah = zh_addr_hash(peer) | 1;
    if (auth_throttled(ah)) { msg(resp, 429, "too many failed attempts, retry later"); return 1; }
    if (!token || !*token || !zh_ct_eq(token, ZH.admin_token)) { auth_fail(ah); msg(resp, 401, "missing or invalid token"); return 1; }

    int is_get = strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
    int is_post = strcmp(method, "POST") == 0;
    char *form = (char *)malloc(body_len + 1);
    if (!form) { msg(resp, 500, "out of memory"); return 1; }
    memcpy(form, body ? body : "", body_len);
    form[body_len] = '\0';

#define GET(p, fn) if (is_get && strcmp(route, p) == 0) { fn; free(form); return 1; }
    GET("/api/summary", ep_summary(resp))
    GET("/api/history", ep_history(resp))
    GET("/api/longterm", ep_longterm(qs, resp))
    GET("/api/queries", ep_queries(qs, resp))
    GET("/api/top", ep_top(qs, resp))
    GET("/api/lists", ep_lists(resp))
    GET("/api/upstreams", ep_upstreams(resp))
    GET("/api/peers", ep_peers(resp))
    GET("/api/gravity", ep_gravity(resp))
    GET("/api/adlists", ep_adlists(resp))
    GET("/api/presets/gamut", ep_presets_gamut(qs, resp))
    GET("/api/recover", ep_recover_get(resp))
    GET("/api/presets", ep_presets(resp))
    GET("/api/cache", ep_cache(resp))
    GET("/api/lookup", ep_lookup(qs, resp))
    GET("/api/groups", ep_groups(resp))
    GET("/api/local", ep_local(resp))
    GET("/api/dhcp", ep_dhcp(resp))
    GET("/api/dhcp6", ep_dhcp6(resp))
    GET("/api/config", ep_config(resp))
#undef GET
    if (is_post) {
        char a[ZH_NAME_MAX], b[64], c[64], d[64];
        int handled = 1;
        if (strcmp(route, "/api/presets/check") == 0) ep_presets_check(form, resp);
        else if (strcmp(route, "/api/presets/suggest") == 0) ep_presets_suggest(form, resp);
        else if (strcmp(route, "/api/recover") == 0) { int rc = zh_recover_restore(); if (rc == 0) { zh_config_restart_daemon(); msg(resp, 200, "the last known good configuration is back; restarting"); } else msg(resp, 404, rc == -1 ? "no last known good configuration has been kept yet" : "could not write the env file"); }
        else if (strcmp(route, "/api/presets/apply") == 0) ep_presets_apply(form, resp);
        else if (strcmp(route, "/api/presets/repair") == 0) ep_presets_repair(form, resp);
        else if (strcmp(route, "/api/presets/invent") == 0) ep_presets_invent(form, resp);
        else if (strcmp(route, "/api/lists") == 0) ep_lists_change(form, 0, resp);
        else if (strcmp(route, "/api/lists/delete") == 0) ep_lists_change(form, 1, resp);
        else if (strcmp(route, "/api/blocking") == 0) ep_blocking(form, resp);
        else if (strcmp(route, "/api/adlists") == 0) ep_adlist_change(form, 0, resp);
        else if (strcmp(route, "/api/adlists/delete") == 0) ep_adlist_change(form, 1, resp);
        else if (strncmp(route, "/api/groups", 11) == 0 || strncmp(route, "/api/clients", 12) == 0) ep_group_change(form, route, resp);
        else if (strcmp(route, "/api/local") == 0) {
            form_get(form, "name", a, sizeof(a)); form_get(form, "ip", b, sizeof(b));
            int lrc = zh_local_set(a, b);
            msg(resp, lrc == 0 ? 200 : 400, lrc == 0 ? "saved" : "invalid name or address");
        } else if (strcmp(route, "/api/local/delete") == 0) {
            form_get(form, "name", a, sizeof(a));
            int n = zh_local_unset(a);
            msg(resp, 200, n ? "removed" : "not found");
        } else if (strcmp(route, "/api/dhcp/static") == 0) {
            form_get(form, "mac", a, sizeof(a)); form_get(form, "ip", b, sizeof(b)); form_get(form, "host", c, sizeof(c));
            int rc = zh_dhcp_static_set(a, b, c);
            msg(resp, rc == 0 ? 200 : 400, rc == 0 ? "saved" : "invalid mac/ip, or address already reserved");
        } else if (strcmp(route, "/api/dhcp/static/delete") == 0) {
            form_get(form, "mac", a, sizeof(a));
            msg(resp, 200, zh_dhcp_static_delete(a) > 0 ? "removed" : "not found");
        } else if (strcmp(route, "/api/dhcp6/static") == 0) {
            form_get(form, "duid", a, sizeof(a)); form_get(form, "iaid", b, sizeof(b));
            form_get(form, "ip", c, sizeof(c)); form_get(form, "host", d, sizeof(d));
            int rc = zh_dhcp6_static_set(a, (uint32_t)strtoul(b, NULL, 10), c, d);
            msg(resp, rc == 0 ? 200 : 400, rc == 0 ? "saved" : "invalid duid/ip, or address already reserved");
        } else if (strcmp(route, "/api/dhcp6/static/delete") == 0) {
            form_get(form, "duid", a, sizeof(a)); form_get(form, "iaid", b, sizeof(b));
            msg(resp, 200, zh_dhcp6_static_delete(a, (uint32_t)strtoul(b, NULL, 10)) > 0 ? "removed" : "not found");
        } else if (strcmp(route, "/api/gravity/update") == 0) { zh_gravity_update_start(); msg(resp, 200, "gravity update started"); }
        else if (strcmp(route, "/api/gravity/reload") == 0) { zh_gravity_reload_async(); msg(resp, 200, "gravity reload started"); }
        else if (strcmp(route, "/api/cache/flush") == 0) { zh_cache_flush(); msg(resp, 200, "cache flushed"); }
        else if (strcmp(route, "/api/sync/push") == 0) { zh_sync_push_now(); msg(resp, 200, "sync pushed"); }
        else if (strcmp(route, "/api/config") == 0) ep_config_set(form, resp);
        else if (strcmp(route, "/api/restart") == 0) { zh_config_restart_daemon(); msg(resp, 200, "restart requested"); }
        else handled = 0;
        free(form);
        if (handled) return 1;
        msg(resp, 404, "unknown endpoint");
        return 1;
    }
    free(form);
    if (!is_get) { msg(resp, 405, "method not allowed"); return 1; }
    msg(resp, 404, "unknown endpoint");
    return 1;
}
