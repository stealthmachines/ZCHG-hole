/*
 * zh_api.c - admin API + dashboard on the ZCHG HTTP front door.
 * Replaces lighttpd + PHP + the Pi-hole web interface.
 *
 *   GET  /admin                      dashboard (static, no auth; the token is asked in the page)
 *   GET  /api/ping                   liveness, no auth
 *   everything else under /api/ needs  X-ZH-Token: <token>  or  Authorization: Bearer <token>
 *
 *   GET  /api/summary | /api/history | /api/queries | /api/top | /api/lists
 *        /api/upstreams | /api/peers | /api/gravity | /api/cache | /api/lookup | /api/config
 *   POST /api/lists            list=deny|allow&domain=d[&wildcard=1][&comment=..]
 *   POST /api/lists/delete     list=..&domain=..
 *   POST /api/blocking         enabled=0|1[&minutes=N]
 *   POST /api/gravity/update | /api/gravity/reload | /api/cache/flush | /api/sync/push
 *
 * Bodies are application/x-www-form-urlencoded (small, no JSON parser needed).
 */
#define _GNU_SOURCE
#include "zchg_hole.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern const char zh_dashboard_html[];
extern const unsigned int zh_dashboard_html_len;
extern int  zh_gravity_last_rc(void);
extern long zh_gravity_last_run(void);

/* ---- auth failure throttle ------------------------------------------------- */

#define AUTH_SLOTS 64
static struct { uint32_t ip; int fails; time_t start; } g_auth[AUTH_SLOTS];

static int auth_throttled(uint32_t ip) {
    time_t now = time(NULL);
    for (int i = 0; i < AUTH_SLOTS; i++)
        if (g_auth[i].ip == ip && now - g_auth[i].start < 60 && g_auth[i].fails >= 8) return 1;
    return 0;
}

static void auth_fail(uint32_t ip) {
    time_t now = time(NULL);
    int free_i = -1;
    for (int i = 0; i < AUTH_SLOTS; i++) {
        if (g_auth[i].ip == ip) {
            if (now - g_auth[i].start >= 60) { g_auth[i].start = now; g_auth[i].fails = 0; }
            g_auth[i].fails++;
            return;
        }
        if (free_i < 0 && (g_auth[i].ip == 0 || now - g_auth[i].start >= 60)) free_i = i;
    }
    if (free_i < 0) free_i = (int)(ip % AUTH_SLOTS);
    g_auth[free_i].ip = ip;
    g_auth[free_i].start = now;
    g_auth[free_i].fails = 1;
}

/* ---- tiny helpers ------------------------------------------------------------ */

static void respond(zh_resp_t *r, int status, const char *ctype, zh_sb_t *sb) {
    r->status = status;
    r->ctype = ctype;
    r->body = sb->p ? sb->p : strdup("");
    r->len = sb->p ? sb->len : 0;
    r->static_body = 0;
    sb->p = NULL;
}

static void respond_json_msg(zh_resp_t *r, int status, const char *msg) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"ok\":%s,\"message\":", status < 300 ? "true" : "false");
    zh_sb_json_str(&sb, msg);
    zh_sb_printf(&sb, "}");
    respond(r, status, "application/json; charset=utf-8", &sb);
}

static int url_decode(const char *in, size_t n, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        if (c == '+') c = ' ';
        else if (c == '%' && i + 2 < n + 0 + 1 && i + 2 <= n - 1 + 0 + 1 && isxdigit((unsigned char)in[i + 1]) && isxdigit((unsigned char)in[i + 2])) {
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

/* Find key in "a=b&c=d" (query string or form body). */
static int form_get(const char *s, const char *key, char *out, size_t cap) {
    size_t kl = strlen(key);
    while (s && *s) {
        const char *amp = strchr(s, '&');
        size_t seg = amp ? (size_t)(amp - s) : strlen(s);
        if (seg > kl && strncmp(s, key, kl) == 0 && s[kl] == '=')
            return url_decode(s + kl + 1, seg - kl - 1, out, cap) == 0 ? 1 : -1;
        s = amp ? amp + 1 : NULL;
    }
    return 0;
}

static void json_ip(zh_sb_t *sb, uint32_t ip_net) {
    char b[INET_ADDRSTRLEN];
    struct in_addr a = { .s_addr = ip_net };
    inet_ntop(AF_INET, &a, b, sizeof(b));
    zh_sb_json_str(sb, b);
}

/* ---- endpoints ------------------------------------------------------------------ */

static void ep_summary(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    size_t ce, cc; uint64_t ch, cm;
    zh_cache_stats(&ce, &cc, &ch, &cm);
    double pct = ZS.total ? 100.0 * (double)ZS.blocked / (double)ZS.total : 0.0;
    time_t now = time(NULL);
    zh_sb_printf(&sb,
        "{\"version\":\"%s\",\"uptime_sec\":%lld,\"blocking\":%s,\"disabled_until\":%lld,"
        "\"total\":%llu,\"blocked\":%llu,\"blocked_pct\":%.2f,\"cached\":%llu,\"forwarded\":%llu,"
        "\"failed\":%llu,\"local\":%llu,\"special\":%llu,\"refused\":%llu,\"rate_limited\":%llu,"
        "\"unique_clients\":%zu,\"gravity_domains\":%zu,\"custom_deny\":%zu,\"custom_allow\":%zu,"
        "\"local_records\":%zu,\"forward_zones\":%zu,\"privacy\":%d,\"block_mode\":\"%s\","
        "\"cache\":{\"entries\":%zu,\"capacity\":%zu,\"hits\":%llu,\"misses\":%llu},",
        ZH_VERSION, ZH.srv ? (long long)(now - ZH.srv->started_at) : 0LL,
        zh_blocking_active() ? "true" : "false", (long long)ZH.blocking_disabled_until,
        (unsigned long long)ZS.total, (unsigned long long)ZS.blocked, pct,
        (unsigned long long)ZS.cached, (unsigned long long)ZS.forwarded,
        (unsigned long long)ZS.failed, (unsigned long long)ZS.local,
        (unsigned long long)ZS.special, (unsigned long long)ZS.refused,
        (unsigned long long)ZS.rate_limited, zh_unique_clients(), ZH.grav_count,
        zh_custom_get(ZH_LIST_DENY)->n, zh_custom_get(ZH_LIST_ALLOW)->n,
        zh_local_count(), zh_forward_rule_count(), ZH.privacy,
        ZH.block_mode == ZH_BLOCK_NXDOMAIN ? "nxdomain" : ZH.block_mode == ZH_BLOCK_IP ? "ip" : "null",
        ce, cc, (unsigned long long)ch, (unsigned long long)cm);
    zh_sb_printf(&sb, "\"query_types\":{");
    for (int i = 0; i < ZH_QT_SLOTS; i++)
        zh_sb_printf(&sb, "%s\"%s\":%llu", i ? "," : "", ZH_QT_NAMES[i], (unsigned long long)ZS.qtype[i]);
    zh_sb_printf(&sb, "},\"statuses\":{");
    for (int i = 1; i < ZH_ST_MAX; i++) {
        zh_sb_printf(&sb, "%s", i > 1 ? "," : "");
        zh_sb_json_str(&sb, ZH_ST_NAMES[i]);
        zh_sb_printf(&sb, ":%llu", (unsigned long long)ZS.by_status[i]);
    }
    zh_sb_printf(&sb, "}}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_history(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    uint64_t cur = (uint64_t)time(NULL) / 600;
    zh_sb_printf(&sb, "{\"bucket_seconds\":600,\"slots\":[");
    int first = 1;
    for (uint64_t e = cur - (ZH_HIST_SLOTS - 1); e <= cur; e++) {
        uint64_t ep; uint32_t t, b, c;
        zh_hist_get((size_t)(e % ZH_HIST_SLOTS), &ep, &t, &b, &c);
        if (ep != e) { t = b = c = 0; }
        zh_sb_printf(&sb, "%s[%llu,%u,%u,%u]", first ? "" : ",", (unsigned long long)(e * 600), t, b, c);
        first = 0;
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_queries(const char *qs, zh_resp_t *r) {
    char v[64];
    long limit = 100;
    int status_filter = -1;
    char client_filter[INET_ADDRSTRLEN] = "";
    char dom_filter[128] = "";
    if (form_get(qs, "limit", v, sizeof(v)) == 1) limit = strtol(v, NULL, 10);
    if (limit < 1) limit = 1;
    if (limit > 1000) limit = 1000;
    if (form_get(qs, "status", v, sizeof(v)) == 1) status_filter = atoi(v);
    form_get(qs, "client", client_filter, sizeof(client_filter));
    form_get(qs, "domain", dom_filter, sizeof(dom_filter));
    for (char *c = dom_filter; *c; c++) *c = (char)tolower((unsigned char)*c);

    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"total_logged\":%zu,\"queries\":[", zh_log_count());
    int first = 1;
    long emitted = 0;
    for (size_t k = 0; k < zh_log_count() && emitted < limit; k++) {
        const zh_logent_t *e = zh_log_get(k);
        if (!e) break;
        if (status_filter >= 0 && e->status != status_filter) continue;
        if (status_filter == -2) continue;
        char cb[INET_ADDRSTRLEN];
        struct in_addr ca = { .s_addr = e->client };
        inet_ntop(AF_INET, &ca, cb, sizeof(cb));
        if (client_filter[0] && strcmp(client_filter, cb) != 0) continue;
        if (dom_filter[0] && !strstr(e->domain, dom_filter)) continue;
        zh_sb_printf(&sb, "%s{\"seq\":%llu,\"ts\":%llu,\"client\":", first ? "" : ",",
                     (unsigned long long)e->seq, (unsigned long long)e->ts_ms);
        zh_sb_json_str(&sb, cb);
        zh_sb_printf(&sb, ",\"type\":%u,\"status\":%u,\"latency_ms\":%u,\"upstream\":%d,\"domain\":",
                     (unsigned)e->qtype, (unsigned)e->status, (unsigned)e->latency_ms,
                     e->upstream == 255 ? -1 : (int)e->upstream);
        zh_sb_json_str(&sb, e->domain);
        zh_sb_printf(&sb, "}");
        first = 0;
        emitted++;
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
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
    if (n > 100) n = 100;
    zh_top_item_t *items = (zh_top_item_t *)calloc((size_t)n, sizeof(*items));
    if (!items) { respond_json_msg(r, 500, "out of memory"); return; }
    size_t cnt = zh_top(kind, items, (size_t)n);
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"top\":[");
    for (size_t i = 0; i < cnt; i++) {
        zh_sb_printf(&sb, "%s{\"key\":", i ? "," : "");
        zh_sb_json_str(&sb, items[i].key);
        zh_sb_printf(&sb, ",\"count\":%llu}", (unsigned long long)items[i].count);
    }
    zh_sb_printf(&sb, "]}");
    free(items);
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_lists(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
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
            zh_sb_printf(&sb, ",\"wildcard\":%s,\"mtime\":%llu,\"comment\":", e->wildcard ? "true" : "false",
                         (unsigned long long)e->mtime_ms);
            zh_sb_json_str(&sb, e->comment);
            zh_sb_printf(&sb, "}");
            first = 0;
        }
        zh_sb_printf(&sb, "]");
    }
    zh_sb_printf(&sb, "}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_lists_change(const char *body, int del, zh_resp_t *r) {
    char list[16] = "", domain[ZH_NAME_MAX] = "", wc[8] = "", comment[ZH_COMMENT_MAX] = "";
    form_get(body, "list", list, sizeof(list));
    form_get(body, "domain", domain, sizeof(domain));
    form_get(body, "wildcard", wc, sizeof(wc));
    form_get(body, "comment", comment, sizeof(comment));
    int which = strcmp(list, "allow") == 0 ? ZH_LIST_ALLOW : strcmp(list, "deny") == 0 ? ZH_LIST_DENY : -1;
    if (which < 0 || !domain[0]) { respond_json_msg(r, 400, "need list=allow|deny and domain=..."); return; }
    int rc = del ? zh_custom_remove(which, domain)
                 : zh_custom_add(which, domain, wc[0] == '1' || strcmp(wc, "true") == 0, comment, 0, 0, 0);
    if (rc < 0) respond_json_msg(r, 400, "invalid domain");
    else respond_json_msg(r, 200, del ? (rc ? "removed" : "not found") : "saved");
}

static void ep_blocking(const char *body, zh_resp_t *r) {
    char en[8] = "", mins[16] = "";
    form_get(body, "enabled", en, sizeof(en));
    form_get(body, "minutes", mins, sizeof(mins));
    if (!en[0]) { respond_json_msg(r, 400, "need enabled=0|1"); return; }
    if (en[0] == '1') { ZH.blocking_enabled = 1; ZH.blocking_disabled_until = 0; }
    else {
        ZH.blocking_enabled = 0;
        long m = strtol(mins, NULL, 10);
        ZH.blocking_disabled_until = (m > 0 && m <= 1440) ? time(NULL) + m * 60 : 0;
    }
    respond_json_msg(r, 200, ZH.blocking_enabled ? "blocking enabled" : "blocking disabled");
}

static void ep_upstreams(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"upstreams\":[");
    for (int i = 0; i < ZH.up_count; i++) {
        zh_sb_printf(&sb, "%s{\"address\":", i ? "," : "");
        char b[INET_ADDRSTRLEN + 8];
        struct in_addr a = { .s_addr = ZH.up_ip[i] };
        char ipb[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &a, ipb, sizeof(ipb));
        snprintf(b, sizeof(b), "%s:%u", ipb, ZH.up_port[i]);
        zh_sb_json_str(&sb, b);
        zh_sb_printf(&sb, ",\"rtt_ema_ms\":%.2f,\"sent\":%llu,\"ok\":%llu,\"failed\":%llu}", ZH.up_ema[i],
                     (unsigned long long)ZH.up_sent[i], (unsigned long long)ZH.up_ok[i],
                     (unsigned long long)ZH.up_fail[i]);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_peers(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"sync_interval\":%d,\"last_push\":%lld,\"pushed\":%llu,\"applied\":%llu,\"peers\":[",
                 ZH.sync_interval, (long long)ZH.sync_last_push, (unsigned long long)ZH.sync_pushed,
                 (unsigned long long)ZH.sync_applied);
    for (int i = 0; i < ZH.peer_count; i++) {
        zh_sb_printf(&sb, "%s", i ? "," : "");
        json_ip(&sb, ZH.peers[i]);
    }
    zh_sb_printf(&sb, "]}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_gravity(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"domains\":%zu,\"loaded_at\":%lld,\"updating\":%s,\"last_run\":%ld,\"last_rc\":%d,\"interval_hours\":%d}",
                 ZH.grav_count, (long long)ZH.grav_loaded_at, ZH.grav_updating ? "true" : "false",
                 zh_gravity_last_run(), zh_gravity_last_rc(), ZH.grav_interval_h);
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_cache(zh_resp_t *r) {
    size_t ce, cc; uint64_t ch, cm;
    zh_cache_stats(&ce, &cc, &ch, &cm);
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"entries\":%zu,\"capacity\":%zu,\"hits\":%llu,\"misses\":%llu}", ce, cc,
                 (unsigned long long)ch, (unsigned long long)cm);
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_lookup(const char *qs, zh_resp_t *r) {
    char d[ZH_NAME_MAX] = "", norm[ZH_NAME_MAX];
    form_get(qs, "domain", d, sizeof(d));
    int wc = 0;
    if (zh_norm_domain(d, norm, sizeof(norm), &wc) != 0) { respond_json_msg(r, 400, "invalid domain"); return; }
    uint32_t f = zh_classify(norm, strlen(norm));
    uint32_t lip = 0;
    int local = zh_local_lookup(norm, &lip);
    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "{\"domain\":");
    zh_sb_json_str(&sb, norm);
    const char *verdict = (f & ZH_F_ALLOW) ? "allowed" : (f & ZH_F_DENY) ? "blocked (denylist)" :
                          (f & ZH_F_GRAV) ? "blocked (gravity)" : local ? "local record" : "not listed";
    zh_sb_printf(&sb, ",\"allow\":%s,\"deny\":%s,\"gravity\":%s,\"local\":%s,\"verdict\":",
                 (f & ZH_F_ALLOW) ? "true" : "false", (f & ZH_F_DENY) ? "true" : "false",
                 (f & ZH_F_GRAV) ? "true" : "false", local ? "true" : "false");
    zh_sb_json_str(&sb, verdict);
    zh_sb_printf(&sb, "}");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

static void ep_config(zh_resp_t *r) {
    zh_sb_t sb;
    zh_sb_init(&sb);
    char host[128];
    snprintf(host, sizeof(host), "%s", ZH.hostname);
    zh_sb_printf(&sb, "{\"hostname\":");
    zh_sb_json_str(&sb, host);
    zh_sb_printf(&sb, ",\"dns_port\":%u,\"rate_limit\":%d,\"privacy\":%d,\"open_resolver\":%s,"
                 "\"cache_min_ttl\":%u,\"cache_max_ttl\":%u,\"query_log_disk\":%s}",
                 ZH.dns_port, ZH.rate_limit, ZH.privacy, ZH.open_resolver ? "true" : "false",
                 ZH.cache_min_ttl, ZH.cache_max_ttl, ZH.qlog_disk ? "true" : "false");
    respond(r, 200, "application/json; charset=utf-8", &sb);
}

/* ---- dispatch -------------------------------------------------------------------- */

int zh_api_handle(const char *method, const char *path, const char *body, size_t body_len,
                  const char *token, uint32_t peer_ip_net, zh_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));

    if (strcmp(path, "/admin") == 0 || strcmp(path, "/admin/") == 0) {
        resp->status = 200;
        resp->ctype = "text/html; charset=utf-8";
        resp->body = (char *)zh_dashboard_html;
        resp->len = zh_dashboard_html_len;
        resp->static_body = 1;
        return 1;
    }
    if (strncmp(path, "/api/", 5) != 0) return 0;

    if (strcmp(path, "/api/ping") == 0) { respond_json_msg(resp, 200, "pong"); return 1; }

    char route[128];
    const char *qmark = strchr(path, '?');
    size_t rl = qmark ? (size_t)(qmark - path) : strlen(path);
    if (rl >= sizeof(route)) { respond_json_msg(resp, 414, "path too long"); return 1; }
    memcpy(route, path, rl);
    route[rl] = '\0';
    const char *qs = qmark ? qmark + 1 : "";

    /* authentication */
    if (auth_throttled(peer_ip_net)) { respond_json_msg(resp, 429, "too many failed attempts, retry later"); return 1; }
    if (!token || !*token || !zh_ct_eq(token, ZH.admin_token)) {
        auth_fail(peer_ip_net);
        respond_json_msg(resp, 401, "missing or invalid token");
        return 1;
    }

    int is_get = strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
    int is_post = strcmp(method, "POST") == 0;

    char form[2048];
    size_t fl = body_len < sizeof(form) - 1 ? body_len : sizeof(form) - 1;
    memcpy(form, body ? body : "", fl);
    form[fl] = '\0';

    if (is_get) {
        if (strcmp(route, "/api/summary") == 0)   { ep_summary(resp); return 1; }
        if (strcmp(route, "/api/history") == 0)   { ep_history(resp); return 1; }
        if (strcmp(route, "/api/queries") == 0)   { ep_queries(qs, resp); return 1; }
        if (strcmp(route, "/api/top") == 0)       { ep_top(qs, resp); return 1; }
        if (strcmp(route, "/api/lists") == 0)     { ep_lists(resp); return 1; }
        if (strcmp(route, "/api/upstreams") == 0) { ep_upstreams(resp); return 1; }
        if (strcmp(route, "/api/peers") == 0)     { ep_peers(resp); return 1; }
        if (strcmp(route, "/api/gravity") == 0)   { ep_gravity(resp); return 1; }
        if (strcmp(route, "/api/cache") == 0)     { ep_cache(resp); return 1; }
        if (strcmp(route, "/api/lookup") == 0)    { ep_lookup(qs, resp); return 1; }
        if (strcmp(route, "/api/config") == 0)    { ep_config(resp); return 1; }
    } else if (is_post) {
        if (strcmp(route, "/api/lists") == 0)         { ep_lists_change(form, 0, resp); return 1; }
        if (strcmp(route, "/api/lists/delete") == 0)  { ep_lists_change(form, 1, resp); return 1; }
        if (strcmp(route, "/api/blocking") == 0)      { ep_blocking(form, resp); return 1; }
        if (strcmp(route, "/api/gravity/update") == 0){ zh_gravity_update_start(); respond_json_msg(resp, 200, "gravity update started"); return 1; }
        if (strcmp(route, "/api/gravity/reload") == 0){ zh_gravity_reload(); respond_json_msg(resp, 200, "gravity reloaded"); return 1; }
        if (strcmp(route, "/api/cache/flush") == 0)   { zh_cache_flush(); respond_json_msg(resp, 200, "cache flushed"); return 1; }
        if (strcmp(route, "/api/sync/push") == 0)     { zh_sync_push_now(); respond_json_msg(resp, 200, "sync pushed"); return 1; }
    } else {
        respond_json_msg(resp, 405, "method not allowed");
        return 1;
    }
    respond_json_msg(resp, 404, "unknown endpoint");
    return 1;
}
