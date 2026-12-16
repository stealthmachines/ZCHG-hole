/*
 * zh_presets.c - every preset in one C table. The dashboard reads it from /api/presets (so there is no second copy in JavaScript), and
 * `zchg_daemon --presets-test` loops through all of them in one go, applying each to a model of the managed settings, and checks that no preset
 * leaves anything of the one before it. `zchg_daemon --presets-json` prints the table.
 *
 * Each preset starts from the Restore-defaults baseline for the settings presets manage; a "mode" setting is always reset, a "value" setting
 * (upstreams, sync interval, trust anchor, cache TTLs, privacy) only when its current value is one a preset put there, so a value typed by hand stays.
 * sets: which circles of the dashboard's Venn wheel the preset sits in. R = resolves for itself, M = uses the mesh, E = encrypted or hidden transport.
 */
#define _POSIX_C_SOURCE 200809L
#include "zchg_hole.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S_R 1u
#define S_M 2u
#define S_E 4u
typedef struct { const char *k, *v; } kv_t;
typedef struct {
    const char *id, *label, *brief, *desc, *since, *use;
    kv_t kv[10]; unsigned sets; int third, dnssec, full;
} preset_t;

static const kv_t DEFAULTS[] = {
    { "ZH_ITERATIVE", "" }, { "ZH_DNSSEC", "0" }, { "ZH_DNSSEC_TA", "" }, { "ZH_UPSTREAMS", "1.1.1.1,9.9.9.9" }, { "ZH_HDGL_UPSTREAM", "0" },
    { "ZH_SYNC_INTERVAL", "300" }, { "ZH_CACHE_MIN_TTL", "0" }, { "ZH_CACHE_MAX_TTL", "86400" }, { "ZH_PRIVACY", "0" }, { "ZH_ONION", "0" },
};
#define ND ((int)(sizeof DEFAULTS / sizeof DEFAULTS[0]))
static const char *MODE_KEYS[] = { "ZH_ITERATIVE", "ZH_DNSSEC", "ZH_HDGL_UPSTREAM", "ZH_ONION" };

static const preset_t P[] = {
    { "recursive", "Recursive (root hints)", "Recursive",
      "Resolve straight from the DNS root hierarchy instead of forwarding - no dependence on any upstream provider.",
      "living-v0", "Default for your own nodes. Queries leave in plain DNS.",
      { { "ZH_ITERATIVE", "1" }, { "ZH_DNSSEC", "0" } }, S_R, 0, 0, 0 },
    { "recursive-dnssec", "Recursive + DNSSEC (hardened)", "+DNSSEC",
      "Root-hints resolution with DNSSEC validation, so a tampered or spoofed answer is rejected instead of served.",
      "living-v0", "Public-facing nodes. Validation uses OpenSSL.",
      { { "ZH_ITERATIVE", "1" }, { "ZH_DNSSEC", "1" } }, S_R, 0, 1, 0 },
    { "doh", "Forwarding (DoH)", "DoH",
      "Forward to a DNS-over-HTTPS resolver - encrypted inside ordinary HTTPS, so it blends in with other web traffic.",
      "living-v0", "Legacy and outward payload. Third party (Cloudflare, Google) and OpenSSL.",
      { { "ZH_UPSTREAMS", "https://1.1.1.1/dns-query#cloudflare-dns.com,https://8.8.8.8/dns-query#dns.google" }, { "ZH_ITERATIVE", "0" }, { "ZH_DNSSEC", "0" } }, S_E, 1, 0, 0 },
    { "dot", "Forwarding (DoT)", "DoT",
      "Forward to a DNS-over-TLS resolver - encrypted on its own dedicated port (853) rather than sharing the HTTPS port.",
      "living-v0", "Legacy. Third party, and port 853 is easy to block.",
      { { "ZH_UPSTREAMS", "tls://1.1.1.1#cloudflare-dns.com,tls://8.8.8.8#dns.google" }, { "ZH_ITERATIVE", "0" }, { "ZH_DNSSEC", "0" } }, S_E, 1, 0, 0 },
    { "mesh", "HA / Mesh (cluster redundancy)", "Mesh",
      "Accept forwarded queries from sibling nodes and tighten sync for fast convergence - this project's own mesh-equivalent of HA. Runs the redo-v23 specs: resolves from the root hints with no third-party resolver (nothing to depend on but the mesh itself) and keeps answers at least 5 minutes, so repeats are served locally. Needs ZH_PEERS set under Cluster.",
      "living-v0 (values grown at redo-v15)", "The mesh preset. Does not yet switch on the pipe, seal or converge.",
      { { "ZH_HDGL_UPSTREAM", "1" }, { "ZH_SYNC_INTERVAL", "30" }, { "ZH_ITERATIVE", "1" }, { "ZH_DNSSEC", "0" }, { "ZH_CACHE_MIN_TTL", "300" } }, S_R | S_M, 0, 0, 0 },
    { "standalone", "Standalone (redo-v14, no peer)", "Standalone",
      "The redo-v14 specs on one node, no ZH_PEERS needed: resolves from the root hints with no third-party resolver, answers forwarded to nobody, and keeps answers 5 minutes to 24 hours so repeats are served locally. DNSSEC stays off here: its validation uses OpenSSL, which redo-v14 does not.",
      "redo-v15", "One node, no peers.",
      { { "ZH_ITERATIVE", "1" }, { "ZH_DNSSEC", "0" }, { "ZH_HDGL_UPSTREAM", "0" }, { "ZH_CACHE_MIN_TTL", "300" }, { "ZH_CACHE_MAX_TTL", "86400" } }, S_R, 0, 0, 0 },
    { "tor", "Tor (fast cache-first, private)", "Tor",
      "The cache-first, privacy-minded tuning with an onion engine: DoT forwarding to Cloudflare, Quad9 and Google, answers kept 5 minutes to 24 hours, the query log hides the domain, and this node runs an onion relay (ZH_ONION, redo-v33): circuits of up to six hops built from layers of the tree's own keyed mix, no OpenSSL and no Tor network. Set ZH_ONION_KEY (zchg_daemon --onion-key makes one). DNS itself still goes out over DoT, so it is not hidden by the circuits.",
      "redo-v15 (onion engine redo-v33)", "Onion relay for your own mesh. The DoT part is third party.",
      { { "ZH_UPSTREAMS", "tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net,tls://8.8.8.8#dns.google" }, { "ZH_ITERATIVE", "0" }, { "ZH_DNSSEC", "0" }, { "ZH_CACHE_MIN_TTL", "300" }, { "ZH_CACHE_MAX_TTL", "86400" }, { "ZH_PRIVACY", "2" }, { "ZH_ONION", "1" } }, S_M | S_E, 1, 0, 0 },
    { "restore", "Restore defaults", "Restore",
      "Put every preset-managed setting back to its out-of-the-box value - forwarding to 1.1.1.1/9.9.9.9, DNSSEC off, HA/mesh off, onion off, normal sync interval, cache TTL limits and query-log privacy. Other settings are untouched.",
      "living-v0", "The undo button. Its baseline forwards to third parties.",
      { { NULL, NULL } }, 0, 1, 0, 1 },
};
#define NP ((int)(sizeof P / sizeof P[0]))

/* The goals a user can look for. Scores 0..3 are this project's own judgement from its measurements and tests (VERSIONS.md, RESULTS.md), not a claim of
 * outside proof: 3 = the best this project has for that goal, 0 = nothing for it. Order is fixed; the dashboard reads the names from /api/presets.
 *  BW high bandwidth | AN analog-like (digital bytes shaped as waves; still digital on the wire) | ST stealth / camouflage | IS invisible to the ISP (nothing is
 *  truly invisible: the peer's address, timing and volume stay) | AU passes legacy security audits (TLS, DNSSEC, closed resolver, firewall) | FP no third party
 *  RP cheap on repeated data | MS mesh and redundancy */
#define NG 8
static const char *GOAL_ID[NG]   = { "bw", "an", "st", "isp", "audit", "fp", "rep", "mesh" };
static const char *GOAL_NAME[NG] = { "High bandwidth", "Analog-like (wave-shaped)", "Stealth / camouflage", "Invisible to the ISP", "Passes legacy audits", "No third party", "Cheap on repeats", "Mesh and redundancy" };
static const char *GOAL_HELP[NG] = {
    "Few bytes on the wire per data byte and high speed, as measured.",
    "Digital bytes shaped as waves and strands. It is still digital on the wire; this is the wave-shaped family, not an analog signal.",
    "Hides that traffic exists, or makes it look like something else.",
    "What the ISP can read. The peer's address, timing and volume are still seen by anyone on the path, so no option scores above 3 and none is 'invisible'.",
    "Standard, outside-checked mechanisms an auditor looks for: TLS, DNSSEC, a closed resolver, rate limits, a firewall.",
    "Nothing from outside zchg.org, josefkulovany.com and the stealthmachines repos: no resolver provider, no OpenSSL.",
    "Cost of data the other end has already seen.",
    "Several nodes sharing the work and the state." };
static const signed char PG[][NG] = {      /* same order as P */
    /* recursive        */ { 0, 0, 0, 0, 1, 3, 0, 0 },
    /* recursive-dnssec */ { 0, 0, 0, 0, 3, 2, 0, 0 },
    /* doh              */ { 0, 0, 2, 2, 3, 0, 0, 0 },
    /* dot              */ { 0, 0, 1, 2, 3, 0, 0, 0 },
    /* mesh             */ { 1, 0, 0, 1, 1, 3, 1, 3 },
    /* standalone       */ { 1, 0, 0, 0, 1, 3, 1, 0 },
    /* tor              */ { 0, 0, 1, 2, 2, 1, 1, 2 },
    /* restore          */ { 0, 0, 0, 0, 1, 0, 0, 0 },
};
/* Wire and codec options and daemon switches: not setting bundles, so they sit beside the presets in the ranking and in PRESETS.md. */
typedef struct { const char *id, *label, *kind, *since, *note; signed char g[NG]; double cn, cr; } other_t;   /* cn, cr: measured wire cost on new data and on repeats (bytes on the wire per data byte); 0 = not measured */
static const other_t O[] = {
    { "tafel", "Tafel digital codec", "wire", "redo-v1", "1.06x on new data, the cheapest; digital, first party. The tunnel's codec.", { 3, 0, 0, 1, 1, 3, 1, 0 }, 1.06, 0 },
    { "hybrid", "The hybrid (dense steps + DNA)", "wire", "redo-v12/v13", "2.40x new, 0.145x repeats with no library kept; first party (libc and libm only).", { 2, 0, 0, 1, 1, 3, 3, 0 }, 2.4, 0.145 },
    { "orderfree", "Order-free pipe", "wire", "redo-v23", "1.03x on random, 0.13x on repeats; 149 / 80 KiB/s live between home and the VPS.", { 3, 0, 1, 1, 1, 3, 3, 0 }, 1.03, 0.13 },
    { "fastring", "Fast ring", "wire", "redo-v28", "Byte-identical output, 973 KiB/s on JSON log on loopback.", { 3, 0, 0, 0, 0, 3, 2, 0 }, 0, 0 },
    { "slots", "Slot library + successor links", "wire", "redo-v8/v9", "0.111x on repeats; needs a library kept at both ends.", { 2, 0, 0, 0, 0, 3, 3, 0 }, 2.22, 0.111 },
    { "wavepipe", "Mated-lattice wave pipe", "wire", "living-v21", "1.47x live; digital bytes shaped as waves on a 64x64 grid. Old line, kept for history.", { 2, 3, 1, 1, 0, 3, 0, 0 }, 1.47, 0 },
    { "spiral8", "Spiral8 wave wire", "wire", "redo-v7", "2.00x; two bytes a point on a double-strand spiral. Reference.", { 2, 2, 0, 0, 0, 3, 0, 0 }, 2.0, 0 },
    { "wavestealth", "Wave stealth carrier", "wire", "redo-v4", "Hides that traffic exists (white noise, strand waves), about 1 bit a frame: 1,170x or more. A hiding channel, not a fast one, and not wired into the daemon.", { 0, 3, 3, 2, 0, 3, 0, 0 }, 1170, 0 },
    { "atomstealth", "Atom stealth carrier", "wire", "redo-v3", "Research only: atoms read 8 to 52 percent wrong. Superseded by the wave carrier.", { 0, 2, 1, 1, 0, 3, 0, 0 }, 6554, 0 },
    { "authpipe", "Authenticated, encrypted pipe", "wire", "redo-v27", "Keyed mix only: mutual hello, per-session key, per-datagram tag. Not analysed outside the project.", { 2, 0, 1, 2, 1, 3, 0, 0 }, 0, 0 },
    { "seal", "Sealed node links (ZH_SEAL)", "switch", "redo-v32", "No HTTP on the wire between nodes: a keyed stream on one port. Live on node A and the VPS. Address, timing and volume still visible.", { 1, 0, 2, 2, 1, 3, 0, 1 }, 0, 0 },
    { "converge", "Converged-digest peers + cover frames", "switch", "redo-v31", "Peers admitted by a converged digest, not an address; cover frames at one size hide idleness and frame sizes (not bursts).", { 0, 0, 2, 2, 0, 3, 0, 2 }, 0, 0 },
    { "exit", "Exit through the mesh tunnel", "switch", "redo-v30", "A LAN's TCP leaves from another node, only to addresses the sinkhole answered for; the home line sees only the exit node.", { 1, 0, 1, 3, 0, 3, 0, 2 }, 0, 0 },
    { "onion", "Onion circuits (ZH_ONION)", "switch", "redo-v33", "Up to six hops of layered keyed mix. No forward secrecy, no end-to-end integrity in the stream. Tested on loopback, not deployed.", { 0, 0, 1, 2, 0, 3, 0, 3 }, 0, 0 },
    { "dnssec", "DNSSEC validation", "switch", "living-v0", "Rejects forged answers. Uses OpenSSL.", { 0, 0, 0, 0, 3, 2, 0, 0 }, 0, 0 },
    { "admintls", "Admin dashboard on TLS", "switch", "living-v0", "Self-signed or your own certificate. Uses OpenSSL.", { 0, 0, 0, 0, 3, 1, 0, 0 }, 0, 0 },
    { "closed", "Closed resolver, rate limit, allowed nets", "switch", "living-v0", "ZH_ALLOW_NETS, ZH_RATE_LIMIT, ZH_OPEN off: not an open resolver.", { 0, 0, 0, 0, 3, 3, 0, 0 }, 0, 0 },
    { "publicbuild", "Sanitized public build + scan", "switch", "redo-v26", "tools/make_public.sh and public_scan.sh: a tree with nothing private; the build that checks the audit boxes on the VPS.", { 0, 0, 0, 0, 3, 2, 0, 0 }, 0, 0 },
    { "persist", "Genome kept between sessions", "switch", "redo-v25", "The pipe gets cheaper with use: json-log 0.297x to 0.249x over three sessions.", { 1, 0, 0, 0, 0, 3, 3, 0 }, 0, 0 },
};
#define NO ((int)(sizeof O / sizeof O[0]))

static int nkv(const preset_t *p) { int n = 0; while (n < 10 && p->kv[n].k) n++; return n; }

void zh_presets_json(zh_sb_t *sb) {
    zh_sb_printf(sb, "{\"defaults\":{");
    for (int i = 0; i < ND; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, DEFAULTS[i].k); zh_sb_printf(sb, ":"); zh_sb_json_str(sb, DEFAULTS[i].v); }
    zh_sb_printf(sb, "},\"modes\":[");
    for (size_t i = 0; i < sizeof MODE_KEYS / sizeof *MODE_KEYS; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, MODE_KEYS[i]); }
    zh_sb_printf(sb, "],\"goals\":[");
    for (int g = 0; g < NG; g++) { zh_sb_printf(sb, "%s{\"id\":", g ? "," : ""); zh_sb_json_str(sb, GOAL_ID[g]); zh_sb_printf(sb, ",\"name\":"); zh_sb_json_str(sb, GOAL_NAME[g]); zh_sb_printf(sb, ",\"help\":"); zh_sb_json_str(sb, GOAL_HELP[g]); zh_sb_printf(sb, "}"); }
    zh_sb_printf(sb, "],\"presets\":[");
    for (int i = 0; i < NP; i++) {
        const preset_t *p = &P[i];
        zh_sb_printf(sb, "%s{\"id\":", i ? "," : ""); zh_sb_json_str(sb, p->id);
        zh_sb_printf(sb, ",\"label\":"); zh_sb_json_str(sb, p->label);
        zh_sb_printf(sb, ",\"brief\":"); zh_sb_json_str(sb, p->brief);
        zh_sb_printf(sb, ",\"desc\":"); zh_sb_json_str(sb, p->desc);
        zh_sb_printf(sb, ",\"since\":"); zh_sb_json_str(sb, p->since);
        zh_sb_printf(sb, ",\"use\":"); zh_sb_json_str(sb, p->use);
        zh_sb_printf(sb, ",\"sets\":%u,\"third\":%s,\"dnssec\":%s,\"full\":%s,\"settings\":{", p->sets, p->third ? "true" : "false", p->dnssec ? "true" : "false", p->full ? "true" : "false");
        for (int k = 0; k < nkv(p); k++) { zh_sb_printf(sb, "%s", k ? "," : ""); zh_sb_json_str(sb, p->kv[k].k); zh_sb_printf(sb, ":"); zh_sb_json_str(sb, p->kv[k].v); }
        zh_sb_printf(sb, "},\"goals\":[");
        for (int g = 0; g < NG; g++) zh_sb_printf(sb, "%s%d", g ? "," : "", PG[i][g]);
        zh_sb_printf(sb, "]}");
    }
    zh_sb_printf(sb, "],\"others\":[");
    for (int i = 0; i < NO; i++) {
        zh_sb_printf(sb, "%s{\"id\":", i ? "," : ""); zh_sb_json_str(sb, O[i].id); zh_sb_printf(sb, ",\"label\":"); zh_sb_json_str(sb, O[i].label);
        zh_sb_printf(sb, ",\"kind\":"); zh_sb_json_str(sb, O[i].kind); zh_sb_printf(sb, ",\"since\":"); zh_sb_json_str(sb, O[i].since); zh_sb_printf(sb, ",\"note\":"); zh_sb_json_str(sb, O[i].note);
        zh_sb_printf(sb, ",\"cost_new\":%g,\"cost_rep\":%g,\"goals\":[", O[i].cn, O[i].cr);
        for (int g = 0; g < NG; g++) zh_sb_printf(sb, "%s%d", g ? "," : "", O[i].g[g]);
        zh_sb_printf(sb, "]}");
    }
    zh_sb_printf(sb, "]}");
}

/* ---- the batch: every preset applied in a loop to a model of the managed settings ---- */
typedef struct { char v[ND][300]; } state_t;
static int key_ix(const char *k) { for (int i = 0; i < ND; i++) if (!strcmp(DEFAULTS[i].k, k)) return i; return -1; }
static int is_mode(const char *k) { for (size_t i = 0; i < sizeof MODE_KEYS / sizeof *MODE_KEYS; i++) if (!strcmp(MODE_KEYS[i], k)) return 1; return 0; }
static int preset_sets(const char *k, const char *val) { for (int i = 0; i < NP; i++) if (!P[i].full) for (int j = 0; j < nkv(&P[i]); j++) if (!strcmp(P[i].kv[j].k, k) && !strcmp(P[i].kv[j].v, val)) return 1; return 0; }
static void st_defaults(state_t *s) { for (int i = 0; i < ND; i++) snprintf(s->v[i], sizeof s->v[i], "%s", DEFAULTS[i].v); }
static void st_apply(state_t *s, const preset_t *p) {
    for (int i = 0; i < ND; i++) if (p->full || is_mode(DEFAULTS[i].k) || preset_sets(DEFAULTS[i].k, s->v[i])) snprintf(s->v[i], sizeof s->v[i], "%s", DEFAULTS[i].v);
    for (int j = 0; j < nkv(p); j++) { int i = key_ix(p->kv[j].k); if (i < 0) { fprintf(stderr, "preset %s sets unmanaged key %s\n", p->id, p->kv[j].k); continue; } snprintf(s->v[i], sizeof s->v[i], "%s", p->kv[j].v); }
}
static int st_eq(const state_t *a, const state_t *b) { for (int i = 0; i < ND; i++) if (strcmp(a->v[i], b->v[i])) return 0; return 1; }


/* ---- foreseeing dud configurations -------------------------------------------------------------------------------------------------------------
 * A rule check over a proposed set of settings. Each rule is grounded in what the daemon does (zh_dns.c, zh_onion_node.c, zh_tunnel.c, zh_seal.c), not a
 * guess: level 2 = dud (it will not do what it says, or not start), 1 = warning (it works, but not as the label promises), 0 = note.
 * Settings the preset system manages come from the proposal; everything else (peers, keys, tunnel roles) is read from the running daemon's environment. */
typedef const char *(*zh_get_t)(const char *key);
typedef struct { int level; const char *id; char msg[260]; } finding_t;
#define MAXF 16
static const char *gv(zh_get_t get, const char *k) { const char *v = get(k); return v ? v : ""; }
static int on(zh_get_t get, const char *k) { const char *v = gv(get, k); return v[0] && strcmp(v, "0") != 0; }
static int has_third(const char *list) {
    static const char *T[] = { "1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8", "8.8.4.4", "cloudflare", "dns.google", "quad9" };
    for (size_t i = 0; i < sizeof T / sizeof *T; i++) if (strstr(list, T[i])) return 1; return 0;
}
static int add(finding_t *f, int n, int level, const char *id, const char *fmt, const char *a) {
    if (n >= MAXF) return n; f[n].level = level; f[n].id = id; snprintf(f[n].msg, sizeof f[n].msg, fmt, a ? a : ""); return n + 1;
}
static int hex64(const char *s) { if (strlen(s) != 64) return 0; for (int i = 0; i < 64; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') || (s[i] >= 'A' && s[i] <= 'F'))) return 0; return 1; }
static int zh_presets_check(zh_get_t get, finding_t *f) {
    int n = 0, dnssec = on(get, "ZH_DNSSEC");
    const char *up = gv(get, "ZH_UPSTREAMS");
    /* the daemon skips a token it cannot parse (zh_upstream_parse), so "none" leaves the list empty; an empty list turns recursion on unless ZH_ITERATIVE is explicitly 0 (zh_config.c) */
    int empty = !up[0] || !strcmp(up, "none"), iter_unset = !gv(get, "ZH_ITERATIVE")[0];
    int iter = on(get, "ZH_ITERATIVE") || (iter_unset && empty);
    if (empty) up = "";
    if (dnssec && !iter) n = add(f, n, 2, "dnssec-no-recursion", "DNSSEC is on but this node forwards. Only root-hints resolution validates, so answers from the forwarder are NOT validated. Turn Recursive on, or DNSSEC off.", NULL);
    if (iter && !dnssec && !empty) n = add(f, n, 1, "recursion-falls-back", has_third(up) ? "Resolves from the root, but when that fails it falls back to %s, which is third party. Clear the upstream list for no fallback." : "Resolves from the root, but when that fails it falls back to the configured forwarder (%s).", up);
    if (!iter && !empty && has_third(up) && strncmp(up, "hdgl://", 7)) n = add(f, n, 1, "third-party-upstream", "Queries go to %s: a third party sees every name asked.", up);
    if (!iter && empty && !on(get, "ZH_HDGL_UPSTREAM")) n = add(f, n, 2, "no-resolver", "Recursion is off and there is no upstream and no mesh forwarding: nothing can answer a name that is not local or cached.", NULL);
    if (on(get, "ZH_HDGL_UPSTREAM") && !gv(get, "ZH_PEERS")[0]) n = add(f, n, 2, "mesh-no-peers", "Mesh forwarding is on but ZH_PEERS is empty: there is no sibling to answer or to ask.", NULL);
    if (on(get, "ZH_ONION")) {
        if (!hex64(gv(get, "ZH_ONION_KEY"))) n = add(f, n, 2, "onion-no-key", "The onion relay is on but ZH_ONION_KEY is not 64 hex characters, so the relay will not start (zchg_daemon --onion-key makes one).", NULL);
        else n = add(f, n, 0, "onion-relay-only", "The onion relay only listens for circuits; nothing routes DNS or the exit through it yet.", NULL);
    }
    long cmin = atol(gv(get, "ZH_CACHE_MIN_TTL")), cmax = gv(get, "ZH_CACHE_MAX_TTL")[0] ? atol(gv(get, "ZH_CACHE_MAX_TTL")) : 86400;
    if (cmin > cmax) n = add(f, n, 1, "cache-min-above-max", "The cache minimum is above the maximum, so the maximum wins and the minimum is ignored.", NULL);
    long sync = atol(gv(get, "ZH_SYNC_INTERVAL")); if (sync > 0 && sync < 5) n = add(f, n, 1, "sync-too-fast", "A sync interval under 5 seconds makes the nodes talk constantly.", NULL);
    if (on(get, "ZH_TUNNEL_TRANSPARENT") && on(get, "ZH_TUNNEL_EXIT")) n = add(f, n, 2, "tunnel-both-roles", "Home (transparent) and exit roles are both on: traffic would leave and re-enter the same node.", NULL);
    if (on(get, "ZH_TUNNEL_TRANSPARENT") && !gv(get, "ZH_TUNNEL_PEER")[0]) n = add(f, n, 2, "transparent-no-peer", "The transparent tunnel has no ZH_TUNNEL_PEER to leave through.", NULL);
    if (on(get, "ZH_TUNNEL_EXIT") && !on(get, "ZH_TUNNEL")) n = add(f, n, 1, "exit-no-tunnel", "The exit role is on but ZH_TUNNEL is off.", NULL);
    if (on(get, "ZH_SEAL") && atoi(gv(get, "ZH_SEAL_PORT")) <= 0) n = add(f, n, 2, "seal-no-port", "ZH_SEAL is on without ZH_SEAL_PORT, so links stay unsealed.", NULL);
    if (on(get, "ZH_SEAL")) n = add(f, n, 0, "seal-both-ends", "Sealing needs the same settings on both ends, or the nodes stop talking to each other.", NULL);
    if (on(get, "ZH_CONVERGE") && !gv(get, "ZH_PEERS")[0] && !on(get, "ZH_TUNNEL")) n = add(f, n, 1, "converge-alone", "Converged-digest peers is on but there is no peer or tunnel to converge with.", NULL);
    if (on(get, "ZH_OPEN") && !gv(get, "ZH_ALLOW_NETS")[0]) n = add(f, n, 1, "open-resolver", "ZH_OPEN is on with no allowed networks: this is an open resolver, which an audit will flag.", NULL);
    return n;
}
static int verdict_of(const finding_t *f, int n) { int v = 0; for (int i = 0; i < n; i++) if (f[i].level + 1 > v) v = f[i].level + 1; return v; }   /* 0 ok, 1 notes only, 2 warn, 3 dud */
void zh_presets_check_json(zh_sb_t *sb, const char *(*get)(const char *)) {
    finding_t f[MAXF]; int n = zh_presets_check(get, f), v = verdict_of(f, n);
    zh_sb_printf(sb, "{\"verdict\":\"%s\",\"findings\":[", v >= 3 ? "dud" : v == 2 ? "warn" : "ok");
    for (int i = 0; i < n; i++) { zh_sb_printf(sb, "%s{\"level\":%d,\"id\":", i ? "," : "", f[i].level); zh_sb_json_str(sb, f[i].id); zh_sb_printf(sb, ",\"msg\":"); zh_sb_json_str(sb, f[i].msg); zh_sb_printf(sb, "}"); }
    zh_sb_printf(sb, "]}");
}
/* a model environment for the batch: the proposal on top of fixed extras */
static const char *g_extra_peers = "10.0.0.2", *g_extra_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const state_t *g_model; static int g_model_peers = 1, g_model_key = 1;
static const char *model_get(const char *k) {
    int i = key_ix(k); if (i >= 0 && g_model) return g_model->v[i];
    if (!strcmp(k, "ZH_PEERS")) return g_model_peers ? g_extra_peers : "";
    if (!strcmp(k, "ZH_ONION_KEY")) return g_model_key ? g_extra_key : "";
    return "";
}
static int model_verdict(const state_t *s, int peers, int key, finding_t *f, int *n) { g_model = s; g_model_peers = peers; g_model_key = key; *n = zh_presets_check(model_get, f); return verdict_of(f, *n); }
static int has_id(const finding_t *f, int n, const char *id) { for (int i = 0; i < n; i++) if (!strcmp(f[i].id, id)) return 1; return 0; }

int zh_presets_space(int print) {            /* every combination of the four mode switches and four upstream kinds, with its verdict */
    static const char *UPS[4] = { "", "https://1.1.1.1/dns-query#cloudflare-dns.com", "tls://9.9.9.9#dns.quad9.net", "hdgl://10.0.0.2" };
    static const char *UN[4] = { "default", "DoH", "DoT", "mesh" };
    int cnt[4] = { 0, 0, 0, 0 };
    if (print) printf("recursive dnssec mesh onion upstream  verdict  why\n");
    for (int c = 0; c < 64; c++) {
        state_t s; st_defaults(&s); snprintf(s.v[key_ix("ZH_ITERATIVE")], 300, "%s", (c & 1) ? "1" : "0"); snprintf(s.v[key_ix("ZH_DNSSEC")], 300, "%s", (c & 2) ? "1" : "0");
        snprintf(s.v[key_ix("ZH_HDGL_UPSTREAM")], 300, "%s", (c & 4) ? "1" : "0"); snprintf(s.v[key_ix("ZH_ONION")], 300, "%s", (c & 8) ? "1" : "0"); snprintf(s.v[key_ix("ZH_UPSTREAMS")], 300, "%s", UPS[c >> 4]);
        finding_t f[MAXF]; int n, v = model_verdict(&s, 1, 1, f, &n); cnt[v]++;
        if (print) { printf("%-9s %-6s %-4s %-5s %-9s %-8s", (c & 1) ? "yes" : "no", (c & 2) ? "yes" : "no", (c & 4) ? "yes" : "no", (c & 8) ? "yes" : "no", UN[c >> 4], v >= 3 ? "DUD" : v == 2 ? "warn" : "ok");
            for (int i = 0; i < n; i++) if (f[i].level >= 1) printf(" %s", f[i].id); printf("\n"); }
    }
    if (print) printf("%d ok, %d with notes only, %d warnings, %d duds, of 64\n", cnt[0], cnt[1], cnt[2], cnt[3]);
    return cnt[3];
}


/* ---- from a wanted profile to blends: the spider web's target (0..3 per goal) in, the best stacks of presets out ------------------------------------
 * A stack is up to three presets laid over each other in order (a later one wins a setting). A part only counts toward a goal while every setting it
 * sets is still what the final blend says: a part whose settings were overridden has lost what it offered. Score = how much of the wanted profile
 * the surviving parts cover, minus a heavy penalty for a dud and a small one for each warning. The rules of the check above judge each candidate. */
static void st_overlay(state_t *s, const int *ids, int n) {
    st_defaults(s);
    for (int a = 0; a < n; a++) { const preset_t *p = &P[ids[a]]; if (p->full) { st_defaults(s); continue; }
        for (int j = 0; j < nkv(p); j++) { int i = key_ix(p->kv[j].k); if (i >= 0) snprintf(s->v[i], sizeof s->v[i], "%s", p->kv[j].v); } }
}
static int part_survives(const state_t *s, int id) {
    const preset_t *p = &P[id]; if (p->full) return 0;
    for (int j = 0; j < nkv(p); j++) { int i = key_ix(p->kv[j].k); if (i < 0 || strcmp(s->v[i], p->kv[j].v)) return 0; }
    return 1;
}
static const char *live_get_for(const char *k) { int i = key_ix(k); if (i >= 0 && g_model) return g_model->v[i]; return getenv(k); }
typedef struct { int ids[3], n, ach[NG], cover, level_dud, warns, score; state_t st; } cand_t;
void zh_presets_suggest_json(zh_sb_t *sb, const int target[NG]) {
    int need = 0; for (int g = 0; g < NG; g++) need += target[g];
    cand_t best[3]; int nb = 0;
    if (need > 0) {
        int usable[NP], nu = 0; for (int i = 0; i < NP; i++) if (!P[i].full) usable[nu++] = i;
        for (int size = 1; size <= 3; size++) {
            int idx[3] = { 0, 0, 0 };
            for (int a = 0; a < nu; a++) for (int b = (size > 1 ? 0 : -1); b < (size > 1 ? nu : 0); b++) for (int c = (size > 2 ? 0 : -1); c < (size > 2 ? nu : 0); c++) {
                if (size > 1 && b == a) continue; if (size > 2 && (c == a || c == b)) continue;
                cand_t k; memset(&k, 0, sizeof k); idx[0] = usable[a]; if (size > 1) idx[1] = usable[b]; if (size > 2) idx[2] = usable[c]; k.n = size; memcpy(k.ids, idx, sizeof idx);
                st_overlay(&k.st, k.ids, size);
                for (int q = 0; q < size; q++) if (part_survives(&k.st, k.ids[q])) for (int g = 0; g < NG; g++) if (PG[k.ids[q]][g] > k.ach[g]) k.ach[g] = PG[k.ids[q]][g];
                for (int g = 0; g < NG; g++) k.cover += k.ach[g] < target[g] ? k.ach[g] : target[g];
                g_model = &k.st; finding_t f[MAXF]; int n = zh_presets_check(live_get_for, f); g_model = NULL;
                for (int q = 0; q < n; q++) { if (f[q].level == 2) k.level_dud = 1; else if (f[q].level == 1) k.warns++; }
                k.score = k.cover * 10 - 1000 * k.level_dud - 6 * k.warns - size;
                if (k.cover == 0) continue;
                int dup = 0; for (int q = 0; q < nb; q++) if (st_eq(&best[q].st, &k.st) || (!memcmp(best[q].ach, k.ach, sizeof k.ach) && best[q].level_dud == k.level_dud && best[q].warns <= k.warns)) dup = 1; if (dup) continue;   /* same result with more parts, or the same settings: skip */
                int pos = nb; while (pos > 0 && best[pos - 1].score < k.score) pos--;
                if (pos < 3) { for (int q = (nb < 3 ? nb : 2); q > pos; q--) best[q] = best[q - 1]; best[pos] = k; if (nb < 3) nb++; }
            }
        }
    }
    zh_sb_printf(sb, "{\"need\":%d,\"suggestions\":[", need);
    for (int q = 0; q < nb; q++) {
        const cand_t *k = &best[q];
        zh_sb_printf(sb, "%s{\"stack\":[", q ? "," : ""); for (int a = 0; a < k->n; a++) zh_sb_printf(sb, "%s%d", a ? "," : "", k->ids[a]);
        zh_sb_printf(sb, "],\"cover\":%d,\"achieved\":[", k->cover); for (int g = 0; g < NG; g++) zh_sb_printf(sb, "%s%d", g ? "," : "", k->ach[g]);
        g_model = &k->st; finding_t f[MAXF]; int n = zh_presets_check(live_get_for, f); g_model = NULL;
        zh_sb_printf(sb, "],\"verdict\":\"%s\",\"findings\":[", k->level_dud ? "dud" : k->warns ? "warn" : "ok");
        for (int i = 0; i < n; i++) { zh_sb_printf(sb, "%s{\"level\":%d,\"id\":", i ? "," : "", f[i].level); zh_sb_json_str(sb, f[i].id); zh_sb_printf(sb, ",\"msg\":"); zh_sb_json_str(sb, f[i].msg); zh_sb_printf(sb, "}"); }
        zh_sb_printf(sb, "]}");
    }
    zh_sb_printf(sb, "]}");
}

int zh_presets_batch(void) {
    int fails = 0, pairs = 0;
    for (int i = 0; i < NP; i++) for (int k = 0; k < nkv(&P[i]); k++) if (key_ix(P[i].kv[k].k) < 0) { printf("FAIL %s sets %s, which is not a managed setting\n", P[i].id, P[i].kv[k].k); fails++; }
    printf("%s 1. %d presets in the table, every key they set is managed\n", fails ? "FAIL" : "PASS", NP);
    /* 2: for every ordered pair (a then b) the result equals b applied to a fresh baseline: nothing of a is left behind */
    int bad = 0;
    for (int a = 0; a < NP; a++) for (int b = 0; b < NP; b++) {
        state_t s, f; st_defaults(&s); st_defaults(&f); st_apply(&s, &P[a]); st_apply(&s, &P[b]); st_apply(&f, &P[b]); pairs++;
        if (!st_eq(&s, &f)) { printf("FAIL  %s then %s leaves something of the first\n", P[a].id, P[b].id); bad++; }
    }
    printf("%s 2. all %d ordered pairs: the second preset leaves nothing of the first\n", bad ? "FAIL" : "PASS", pairs); fails += bad;
    /* 3: the whole table in a loop, twice, then Restore defaults: back to the baseline */
    state_t s; st_defaults(&s); for (int r = 0; r < 2; r++) for (int i = 0; i < NP; i++) st_apply(&s, &P[i]);
    { state_t d; st_defaults(&d); for (int i = 0; i < NP; i++) if (P[i].full) st_apply(&s, &P[i]); int ok = st_eq(&s, &d); printf("%s 3. every preset twice in a row, then Restore defaults: back to the baseline\n", ok ? "PASS" : "FAIL"); fails += !ok; }
    /* 4: a hand-typed upstream survives a preset that does not set upstreams, and is replaced by one that does */
    { state_t h; st_defaults(&h); snprintf(h.v[key_ix("ZH_UPSTREAMS")], sizeof h.v[0], "10.9.9.9"); st_apply(&h, &P[0]);
      int keep = !strcmp(h.v[key_ix("ZH_UPSTREAMS")], "10.9.9.9"); st_apply(&h, &P[2]); int repl = strstr(h.v[key_ix("ZH_UPSTREAMS")], "cloudflare") != NULL;
      printf("%s 4. a hand-typed upstream is kept by Recursive and replaced by DoH\n", keep && repl ? "PASS" : "FAIL"); fails += !(keep && repl); }
    /* 5: the onion switch is a mode: any preset that does not set it turns it off again */
    { state_t o; st_defaults(&o); for (int i = 0; i < NP; i++) if (!strcmp(P[i].id, "tor")) st_apply(&o, &P[i]);
      int on = !strcmp(o.v[key_ix("ZH_ONION")], "1"); st_apply(&o, &P[0]); int off = !strcmp(o.v[key_ix("ZH_ONION")], "0");
      printf("%s 5. Tor switches the onion relay on and the next preset switches it off\n", on && off ? "PASS" : "FAIL"); fails += !(on && off); }
    /* 6: the Venn wheel can place each preset: sets within the three circles */
    { int ok = 1; for (int i = 0; i < NP; i++) if (P[i].sets > 7u) ok = 0; printf("%s 6. every preset's circles are within R, M, E\n", ok ? "PASS" : "FAIL"); fails += !ok; }
    /* 7: goal scores: one row per preset, every score 0..3, and every goal has at least one preset or option scoring 3 (so each choice on the dashboard has an answer) */
    { int ok = (int)(sizeof PG / sizeof PG[0]) == NP; for (int i = 0; ok && i < NP; i++) for (int g = 0; g < NG; g++) if (PG[i][g] < 0 || PG[i][g] > 3) ok = 0;
      for (int i = 0; i < NO; i++) for (int g = 0; g < NG; g++) if (O[i].g[g] < 0 || O[i].g[g] > 3) ok = 0;
      for (int g = 0; g < NG; g++) { int top = 0; for (int i = 0; i < NP; i++) if (PG[i][g] == 3) top = 1; for (int i = 0; i < NO; i++) if (O[i].g[g] == 3) top = 1; if (!top) { printf("FAIL  goal %s has nothing scoring 3\n", GOAL_ID[g]); ok = 0; } }
      printf("%s 7. %d presets and %d options scored against %d goals, every score 0 to 3, every goal has a best answer\n", ok ? "PASS" : "FAIL", NP, NO, NG); fails += !ok; }
    /* 8: foresight: no built-in preset is a dud on a node that has peers and an onion key; a preset that needs them is a dud without them; known duds are caught */
    { int ok = 1; for (int i = 0; i < NP; i++) { state_t t; st_defaults(&t); st_apply(&t, &P[i]); finding_t f[MAXF]; int n; int v = model_verdict(&t, 1, 1, f, &n); if (v >= 3) { printf("FAIL  %s is a dud even with peers and a key\n", P[i].id); ok = 0; } }
      state_t m; finding_t f[MAXF]; int n; st_defaults(&m); st_apply(&m, &P[4]); model_verdict(&m, 0, 1, f, &n); int mesh_dud = has_id(f, n, "mesh-no-peers");
      st_defaults(&m); st_apply(&m, &P[6]); model_verdict(&m, 1, 0, f, &n); int tor_dud = has_id(f, n, "onion-no-key");
      st_defaults(&m); snprintf(m.v[key_ix("ZH_DNSSEC")], 300, "1"); snprintf(m.v[key_ix("ZH_ITERATIVE")], 300, "0"); model_verdict(&m, 1, 1, f, &n); int dn = has_id(f, n, "dnssec-no-recursion");
      st_defaults(&m); st_apply(&m, &P[0]); model_verdict(&m, 1, 1, f, &n); int fb = has_id(f, n, "recursion-falls-back");
      st_defaults(&m); snprintf(m.v[key_ix("ZH_CACHE_MIN_TTL")], 300, "900"); snprintf(m.v[key_ix("ZH_CACHE_MAX_TTL")], 300, "60"); model_verdict(&m, 1, 1, f, &n); int cm = has_id(f, n, "cache-min-above-max");
      printf("%s 8. no built-in preset is a dud with peers and a key; Mesh without peers, Tor without a key, DNSSEC without recursion are caught (%d%d%d); Recursive's fallback to the default forwarders is flagged (%d); cache min above max is flagged (%d)\n", ok && mesh_dud && tor_dud && dn && fb && cm ? "PASS" : "FAIL", mesh_dud, tor_dud, dn, fb, cm); fails += !(ok && mesh_dud && tor_dud && dn && fb && cm); }
    /* 9: the space map: every one of the 64 combinations gets a verdict, some are duds and some are fine */
    { int duds = zh_presets_space(0); printf("%s 9. all 64 combinations of recursion, DNSSEC, mesh, onion and upstream kind judged: %d duds\n", duds > 0 && duds < 64 ? "PASS" : "FAIL", duds); fails += !(duds > 0 && duds < 64); }
    /* 10: the solver: wanting the mesh goal gets the Mesh preset; wanting no third party and audits gets a stack with no dud; a stack that overrides a part loses what it offered */
    { zh_sb_t sb; zh_sb_init(&sb); int tg[NG] = { 0, 0, 0, 0, 0, 0, 0, 3 }; zh_presets_suggest_json(&sb, tg); int mesh_first = sb.p && strstr(sb.p, "\"stack\":[4]") != NULL; zh_sb_free(&sb);
      zh_sb_init(&sb); int t2[NG] = { 0, 0, 0, 0, 3, 3, 0, 0 }; zh_presets_suggest_json(&sb, t2); int has = sb.p && strstr(sb.p, "\"suggestions\":[{") != NULL; zh_sb_free(&sb);
      zh_sb_init(&sb); int t3[NG] = { 0 }; zh_presets_suggest_json(&sb, t3); int none = sb.p && strstr(sb.p, "\"suggestions\":[]") != NULL; zh_sb_free(&sb);
      int ids[2] = { 4, 3 }; state_t st; st_overlay(&st, ids, 2); int lost = !part_survives(&st, 4) && part_survives(&st, 3);
      printf("%s 10. solver: the mesh goal gets the Mesh preset first (%d), audits plus no third party get suggestions (%d), no target gets none (%d), a part overridden by a later one stops counting (%d)\n", mesh_first && has && none && lost ? "PASS" : "FAIL", mesh_first, has, none, lost); fails += !(mesh_first && has && none && lost); }
    puts(fails ? "FAILED" : "ALL PASSED"); return fails ? 1 : 0;
}
