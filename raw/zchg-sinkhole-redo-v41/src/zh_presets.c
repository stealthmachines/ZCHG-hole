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
#include "zh_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S_R 1u
#define S_M 2u
#define S_E 4u
typedef struct { const char *k, *v; } kv_t;
typedef struct {
    const char *id, *label, *brief, *desc, *since, *use;
    kv_t kv[10]; unsigned sets; int third, dnssec, full;   /* full: resets every setting of its group */
} preset_t;

static const kv_t DEFAULTS[] = {
    { "ZH_ITERATIVE", "" }, { "ZH_DNSSEC", "0" }, { "ZH_DNSSEC_TA", "" }, { "ZH_UPSTREAMS", "1.1.1.1,9.9.9.9" }, { "ZH_HDGL_UPSTREAM", "0" },
    { "ZH_SYNC_INTERVAL", "300" }, { "ZH_CACHE_MIN_TTL", "0" }, { "ZH_CACHE_MAX_TTL", "86400" }, { "ZH_PRIVACY", "0" }, { "ZH_ONION", "0" }, { "ZH_ONION_HOPS", "0" },
    /* the transport group: how nodes talk to each other (a restart applies ZH_PIPE, ZH_SEAL and ZH_CONVERGE; ZH_PIPE_CODEC is live) */
    { "ZH_PIPE", "0" }, { "ZH_PIPE_CODEC", "hybrid" }, { "ZH_SEAL", "0" }, { "ZH_SEAL_PORT", "0" }, { "ZH_CONVERGE", "0" }, { "ZH_CONCEAL", "0" },
};
#define ND ((int)(sizeof DEFAULTS / sizeof DEFAULTS[0]))
static const char *MODE_KEYS[] = { "ZH_ITERATIVE", "ZH_DNSSEC", "ZH_HDGL_UPSTREAM", "ZH_ONION", "ZH_ONION_HOPS", "ZH_PIPE", "ZH_PIPE_CODEC", "ZH_SEAL", "ZH_CONVERGE", "ZH_CONCEAL" };
/* Two groups of settings. A preset resets and sets only the group it belongs to, so a transport preset never undoes the DNS mode and a DNS preset never switches
 * the pipe or the seal off on a node that has them on. Group 0 is the DNS mode (the original presets); group 1 is the transport (pipe, codec, seal, converge). */
static const char *TKEYS[] = { "ZH_PIPE", "ZH_PIPE_CODEC", "ZH_SEAL", "ZH_SEAL_PORT", "ZH_CONVERGE", "ZH_CONCEAL" };
static int key_group(const char *k) { for (size_t i = 0; i < sizeof TKEYS / sizeof *TKEYS; i++) if (!strcmp(TKEYS[i], k)) return 1; return 0; }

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
      "The cache-first, privacy-minded tuning with an onion engine: DoT forwarding to Cloudflare, Quad9 and Google, answers kept 5 minutes to 24 hours, the query log hides the domain. This node runs an onion relay and sends those DoT connections through a circuit of two mesh peers (ZH_ONION_HOPS, the last one the exit), so the provider sees the exit's address, not yours; layers of the tree's own keyed mix, no OpenSSL in the circuit and no Tor network. Relay keys come from the cluster secret, so nothing to configure. Needs two peers running the relay; if no circuit can be built the query fails rather than going out directly.",
      "redo-v15 (onion engine redo-v33)", "Resolver queries leave through a two-hop circuit of your own mesh. The resolver companies are still third party.",
      { { "ZH_UPSTREAMS", "tls://1.1.1.1#cloudflare-dns.com,tls://9.9.9.9#dns.quad9.net,tls://8.8.8.8#dns.google" }, { "ZH_ITERATIVE", "0" }, { "ZH_DNSSEC", "0" }, { "ZH_CACHE_MIN_TTL", "300" }, { "ZH_CACHE_MAX_TTL", "86400" }, { "ZH_PRIVACY", "2" }, { "ZH_ONION", "1" }, { "ZH_ONION_HOPS", "2" } }, S_M | S_E, 1, 0, 0 },
    { "restore", "Restore defaults", "Restore",
      "Put every preset-managed setting back to its out-of-the-box value - forwarding to 1.1.1.1/9.9.9.9, DNSSEC off, HA/mesh off, onion off, normal sync interval, cache TTL limits and query-log privacy. Other settings are untouched.",
      "living-v0", "The undo button. Its baseline forwards to third parties.",
      { { NULL, NULL } }, 0, 1, 0, 1 },
    { "restore-all", "Restore to a basic sinkhole", "Restore all",
      "Everything back to the most basic sinkhole: the same resolver and mode settings as Restore defaults, and also the pipe, seal and converge off, no peers, no tunnel (listener, peer, destination, exit and transparent roles all cleared). Admin token, ports, block lists and DHCP are untouched. This node stops talking to its cluster; the restart it asks for applies it.",
      "this version", "Start over, or take a node out of a mesh. Use Restore defaults when you only want the DNS settings back.",
      { { NULL, NULL } }, 0, 1, 0, 2 },
    { "pipe-hybrid", "Pipe: hybrid codec (genome + dense steps)", "Pipe-hybrid",
      "Carry node-to-node traffic on the order-free UDP pipe with its default codec: the shared genome and dense Spiral8 steps. The fewest bytes on the wire, and cheaper the more the nodes talk (0.13x on repeats). Authenticated and encrypted with a key from the cluster secret.",
      "redo-v12/v23 (selector this version)", "Nodes that talk a lot. Needs peers; a restart switches the pipe on.",
      { { "ZH_PIPE", "1" }, { "ZH_PIPE_CODEC", "hybrid" } }, S_M | S_E, 0, 0, 0 },
    { "pipe-plain", "Pipe: plain codec (encrypted bytes, no coding)", "Pipe-plain",
      "The same pipe, authenticated and encrypted, but the bytes go as they are: no genome, no wave. About 1.2x on the wire in the loopback test. The simplest codec to audit; it gives up the savings.",
      "redo-v23 (selector this version)", "When you want the pipe's transport without its coding. Needs peers; a restart switches the pipe on.",
      { { "ZH_PIPE", "1" }, { "ZH_PIPE_CODEC", "plain" } }, S_M | S_E, 0, 0, 0 },
    { "pipe-spiral8", "Pipe: Spiral8 wave codec", "Pipe-Spiral8",
      "The pipe carrying the bytes as the 9-bit symbols of Spiral8 dense step frames (two strands on the phi ring, the second a check of the first). Still digital on the wire. 2.3x the bytes in the loopback test; no genome.",
      "redo-v7 (wired into the pipe this version)", "The Spiral8 wire, now usable between nodes. Needs peers; a restart switches the pipe on.",
      { { "ZH_PIPE", "1" }, { "ZH_PIPE_CODEC", "spiral8" } }, S_M | S_E, 0, 0, 0 },
    { "pipe-wave", "Pipe: aether wave codec", "Pipe-wave",
      "The pipe carrying the bytes as aether waves: 31 strands a wave, sixteen waves a frame, on the phi ring, each frame read back at the sender and sent the hybrid way instead if it would not decode exactly. Still digital on the wire. About 3.0x the bytes in the loopback test; no genome.",
      "redo-v5 (aether wave link, wired into the pipe this version)", "The wave family, selectable. Needs peers; a restart switches the pipe on.",
      { { "ZH_PIPE", "1" }, { "ZH_PIPE_CODEC", "wave" } }, S_M | S_E, 0, 0, 0 },
    { "sealed", "Sealed node links", "Sealed",
      "Every connection between nodes goes to one port as a keyed stream with no HTTP on the wire (redo-v32). Both ends need the same setting.",
      "redo-v32", "Hides what nodes say to each other from the path (address, timing and volume still show). A restart applies it.",
      { { "ZH_SEAL", "1" }, { "ZH_SEAL_PORT", "9902" } }, S_M | S_E, 0, 0, 0 },
    { "converge", "Converged-digest peers + cover frames", "Converge",
      "Peers are admitted by a converged digest instead of an address, and cover frames at one size hide idleness and frame sizes (redo-v31).",
      "redo-v31", "Nodes behind NAT or with changing addresses. A restart applies it.",
      { { "ZH_CONVERGE", "1" }, { "ZH_CONCEAL", "1" } }, S_M | S_E, 0, 0, 0 },
    { "transport-off", "Transport off (plain HTTP between nodes)", "Transport-off",
      "Switch the pipe, the seal and converge off and set the pipe codec back to hybrid, so nodes talk plain signed HTTP. The undo for the transport presets; it leaves the DNS mode alone.",
      "this version", "The undo for the transport presets. A restart applies it.",
      { { "ZH_PIPE", "0" }, { "ZH_PIPE_CODEC", "hybrid" }, { "ZH_SEAL", "0" }, { "ZH_SEAL_PORT", "0" }, { "ZH_CONVERGE", "0" }, { "ZH_CONCEAL", "0" } }, 0, 0, 0, 0 },
};
#define NP ((int)(sizeof P / sizeof P[0]))

/* The goals a user can look for. Scores 0..3 are this project's own judgement from its measurements and tests (VERSIONS.md, RESULTS.md), not a claim of
 * outside proof: 3 = the best this project has for that goal, 0 = nothing for it. Order is fixed; the dashboard reads the names from /api/presets.
 *  BW high bandwidth | AN analog-like (digital bytes shaped as waves; still digital on the wire) | ST stealth / camouflage | IS invisible to the ISP (nothing is
 *  truly invisible: the peer's address, timing and volume stay) | AU passes legacy security audits (TLS, DNSSEC, closed resolver, firewall) | FP no third party
 *  RP cheap on repeated data | MS mesh and redundancy */
#define NG 9
static const char *GOAL_ID[NG]   = { "bw", "an", "st", "isp", "audit", "fp", "rep", "mesh", "ha" };
static const char *GOAL_NAME[NG] = { "High bandwidth", "Analog-like (wave-shaped)", "Stealth / camouflage", "Invisible to the ISP", "Passes legacy audits", "No third party", "Cheap on repeats", "Mesh and redundancy", "Highly available" };
static const char *GOAL_HELP[NG] = {
    "Few bytes on the wire per data byte and high speed, as measured.",
    "Digital bytes shaped as waves and strands. It is still digital on the wire; this is the wave-shaped family, not an analog signal.",
    "Hides that traffic exists, or makes it look like something else.",
    "What the ISP can read. The peer's address, timing and volume are still seen by anyone on the path, so no option scores above 3 and none is 'invisible'.",
    "Standard, outside-checked mechanisms an auditor looks for: TLS, DNSSEC, a closed resolver, rate limits, a firewall.",
    "Nothing from outside zchg.org, josefkulovany.com and the stealthmachines repos: no resolver provider, no OpenSSL.",
    "Cost of data the other end has already seen.",
    "Several nodes sharing the work and the state.",
    "Keeps answering when a node or a link fails: sibling nodes to fall back on, sessions that renew and resend, a node that resolves for itself, peers admitted without a fixed address. Scored from what the code does; it is not an uptime guarantee." };
static const signed char PG[][NG] = {      /* same order as P */
    /* recursive        */ { 0, 0, 0, 0, 1, 3, 0, 0, 1 },
    /* recursive-dnssec */ { 0, 0, 0, 0, 3, 2, 0, 0, 1 },
    /* doh              */ { 0, 0, 2, 2, 3, 0, 0, 0, 2 },
    /* dot              */ { 0, 0, 1, 2, 3, 0, 0, 0, 2 },
    /* mesh             */ { 1, 0, 0, 1, 1, 3, 1, 3, 3 },
    /* standalone       */ { 1, 0, 0, 0, 1, 3, 1, 0, 1 },
    /* tor              */ { 0, 0, 1, 2, 2, 1, 1, 2, 2 },
    /* restore          */ { 0, 0, 0, 0, 1, 0, 0, 0, 1 },
    /* restore-all      */ { 0, 0, 0, 0, 1, 0, 0, 0, 0 },
    /* pipe-hybrid      */ { 3, 0, 1, 2, 1, 3, 3, 1, 2 },
    /* pipe-plain       */ { 2, 0, 1, 2, 1, 3, 0, 1, 2 },
    /* pipe-spiral8     */ { 1, 2, 0, 2, 0, 3, 0, 1, 2 },
    /* pipe-wave        */ { 0, 3, 1, 2, 0, 3, 0, 1, 2 },
    /* sealed           */ { 1, 0, 2, 2, 1, 3, 0, 1, 1 },
    /* converge         */ { 0, 0, 2, 2, 0, 3, 0, 2, 3 },
    /* transport-off    */ { 1, 0, 0, 0, 1, 3, 0, 0, 0 },
};
/* Wire and codec options and daemon switches: not setting bundles, so they sit beside the presets in the ranking and in PRESETS.md. */
typedef struct { const char *id, *label, *kind, *since, *note; signed char g[NG]; double cn, cr; } other_t;   /* cn, cr: measured wire cost on new data and on repeats (bytes on the wire per data byte); 0 = not measured */
static const other_t O[] = {
    { "tafel", "Tafel digital codec", "wire", "redo-v1", "1.06x on new data, the cheapest; digital, first party. The tunnel's codec.", { 3, 0, 0, 1, 1, 3, 1, 0, 0 }, 1.06, 0 },
    { "hybrid", "The hybrid (dense steps + DNA)", "wire", "redo-v12/v13", "2.40x new, 0.145x repeats with no library kept; first party (libc and libm only).", { 2, 0, 0, 1, 1, 3, 3, 0, 0 }, 2.4, 0.145 },
    { "orderfree", "Order-free pipe", "wire", "redo-v23", "1.03x on random, 0.13x on repeats; 149 / 80 KiB/s live between home and the VPS.", { 3, 0, 1, 1, 1, 3, 3, 0, 2 }, 1.03, 0.13 },
    { "fastring", "Fast ring", "wire", "redo-v28", "Byte-identical output, 973 KiB/s on JSON log on loopback.", { 3, 0, 0, 0, 0, 3, 2, 0, 0 }, 0, 0 },
    { "slots", "Slot library + successor links", "wire", "redo-v8/v9", "0.111x on repeats; needs a library kept at both ends.", { 2, 0, 0, 0, 0, 3, 3, 0, 0 }, 2.22, 0.111 },
    { "wavepipe", "Mated-lattice wave pipe", "wire", "living-v21", "1.47x live; digital bytes shaped as waves on a 64x64 grid. Old line, kept for history.", { 2, 3, 1, 1, 0, 3, 0, 0, 0 }, 1.47, 0 },
    { "spiral8", "Spiral8 wave wire", "wire", "redo-v7", "2.00x; two bytes a point on a double-strand spiral. Reference.", { 2, 2, 0, 0, 0, 3, 0, 0, 0 }, 2.0, 0 },
    { "wavestealth", "Wave stealth carrier", "wire", "redo-v4", "Hides that traffic exists (white noise, strand waves), about 1 bit a frame: 1,170x or more. A hiding channel, not a fast one, and not wired into the daemon.", { 0, 3, 3, 2, 0, 3, 0, 0, 0 }, 1170, 0 },
    { "atomstealth", "Atom stealth carrier", "wire", "redo-v3", "Research only: atoms read 8 to 52 percent wrong. Superseded by the wave carrier.", { 0, 2, 1, 1, 0, 3, 0, 0, 0 }, 6554, 0 },
    { "authpipe", "Authenticated, encrypted pipe", "wire", "redo-v27", "Keyed mix only: mutual hello, per-session key, per-datagram tag. Not analysed outside the project.", { 2, 0, 1, 2, 1, 3, 0, 0, 1 }, 0, 0 },
    { "seal", "Sealed node links (ZH_SEAL)", "switch", "redo-v32", "No HTTP on the wire between nodes: a keyed stream on one port. Live on node A and the VPS. Address, timing and volume still visible.", { 1, 0, 2, 2, 1, 3, 0, 1, 1 }, 0, 0 },
    { "converge", "Converged-digest peers + cover frames", "switch", "redo-v31", "Peers admitted by a converged digest, not an address; cover frames at one size hide idleness and frame sizes (not bursts).", { 0, 0, 2, 2, 0, 3, 0, 2, 3 }, 0, 0 },
    { "exit", "Exit through the mesh tunnel", "switch", "redo-v30", "A LAN's TCP leaves from another node, only to addresses the sinkhole answered for; the home line sees only the exit node.", { 1, 0, 1, 3, 0, 3, 0, 2, 1 }, 0, 0 },
    { "onion", "Onion circuits (ZH_ONION)", "switch", "redo-v33", "Up to six hops of layered keyed mix. No forward secrecy, no end-to-end integrity in the stream. Tested on loopback, not deployed.", { 0, 0, 1, 2, 0, 3, 0, 3, 1 }, 0, 0 },
    { "dnssec", "DNSSEC validation", "switch", "living-v0", "Rejects forged answers. Uses OpenSSL.", { 0, 0, 0, 0, 3, 2, 0, 0, 0 }, 0, 0 },
    { "admintls", "Admin dashboard on TLS", "switch", "living-v0", "Self-signed or your own certificate. Uses OpenSSL.", { 0, 0, 0, 0, 3, 1, 0, 0, 0 }, 0, 0 },
    { "closed", "Closed resolver, rate limit, allowed nets", "switch", "living-v0", "ZH_ALLOW_NETS, ZH_RATE_LIMIT, ZH_OPEN off: not an open resolver.", { 0, 0, 0, 0, 3, 3, 0, 0, 0 }, 0, 0 },
    { "publicbuild", "Sanitized public build + scan", "switch", "redo-v26", "tools/make_public.sh and public_scan.sh: a tree with nothing private; the build that checks the audit boxes on the VPS.", { 0, 0, 0, 0, 3, 2, 0, 0, 0 }, 0, 0 },
    { "persist", "Genome kept between sessions", "switch", "redo-v25", "The pipe gets cheaper with use: json-log 0.297x to 0.249x over three sessions.", { 1, 0, 0, 0, 0, 3, 3, 0, 1 }, 0, 0 },
};
#define NO ((int)(sizeof O / sizeof O[0]))

static int nkv(const preset_t *p) { int n = 0; while (n < 10 && p->kv[n].k) n++; return n; }
static int pgroup(const preset_t *p) { return nkv(p) && key_group(p->kv[0].k); }

static int preset_availability(int pi, char *why, size_t n);
static int g_avail;      /* the API sets it: offer only presets that are available on this node (the batch test leaves it off) */
void zh_presets_filter(int on) { g_avail = on; }
void zh_presets_json(zh_sb_t *sb) {
    zh_sb_printf(sb, "{\"defaults\":{");
    for (int i = 0; i < ND; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, DEFAULTS[i].k); zh_sb_printf(sb, ":"); zh_sb_json_str(sb, DEFAULTS[i].v); }
    zh_sb_printf(sb, "},\"modes\":[");
    for (size_t i = 0; i < sizeof MODE_KEYS / sizeof *MODE_KEYS; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, MODE_KEYS[i]); }
    zh_sb_printf(sb, "],\"transport\":[");
    for (size_t i = 0; i < sizeof TKEYS / sizeof *TKEYS; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, TKEYS[i]); }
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
        { char why[300]; int av = preset_availability(i, why, sizeof why); zh_sb_printf(sb, ",\"status\":\"%s\",\"why\":", av == 2 ? "experimental" : av == 1 ? "warn" : "ok"); zh_sb_json_str(sb, why); }
        zh_sb_printf(sb, ",\"group\":%d,\"sets\":%u,\"third\":%s,\"dnssec\":%s,\"full\":%s,\"settings\":{", pgroup(p), p->sets, p->third ? "true" : "false", p->dnssec ? "true" : "false", p->full ? "true" : "false");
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
    /* A transport preset sets only its own keys. It used to reset the whole transport group first, so choosing a codec on a sealed node also switched
     * the sealing off and cut the node off from its peers. (A full preset, Restore, still resets its group.) */
    if (p->full == 2) { for (int i = 0; i < ND; i++) snprintf(s->v[i], sizeof s->v[i], "%s", DEFAULTS[i].v); return; }     /* the basic sinkhole: both groups */
    if (!(pgroup(p) == 1 && !p->full))
        for (int i = 0; i < ND; i++) if (key_group(DEFAULTS[i].k) == pgroup(p) && (p->full || is_mode(DEFAULTS[i].k) || preset_sets(DEFAULTS[i].k, s->v[i]))) snprintf(s->v[i], sizeof s->v[i], "%s", DEFAULTS[i].v);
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
        const char *ok = gv(get, "ZH_ONION_KEY"); const char *cs = getenv("LN_CLUSTER_SECRET");
        if (ok[0] ? !hex64(ok) : !(cs && *cs)) n = add(f, n, 2, "onion-no-key", "The onion relay is on but it has no usable key: ZH_ONION_KEY is not 64 hex characters and there is no cluster secret to derive one from, so the relay will not start (zchg_daemon --onion-key makes one).", NULL);
        else if (atoi(gv(get, "ZH_ONION_HOPS")) <= 0) n = add(f, n, 0, "onion-relay-only", "The onion relay only listens for circuits; set ZH_ONION_HOPS to send this node's own resolver queries through them.", NULL);
    }
    if (atoi(gv(get, "ZH_ONION_HOPS")) > 0) {
        if (!gv(get, "ZH_PEERS")[0] && !gv(get, "ZH_TUNNEL_PEER")[0]) n = add(f, n, 2, "onion-hops-no-peers", "Circuits are on (ZH_ONION_HOPS) but there are no peers to build them through, so every resolver query would fail.", NULL);
        else if (strncmp(gv(get, "ZH_UPSTREAMS"), "tls://", 6) && strncmp(gv(get, "ZH_UPSTREAMS"), "https://", 8)) n = add(f, n, 0, "onion-hops-no-tls", "Circuits carry DoT and DoH connections; this node has none, so nothing goes through them.", NULL);
    }
    long cmin = atol(gv(get, "ZH_CACHE_MIN_TTL")), cmax = gv(get, "ZH_CACHE_MAX_TTL")[0] ? atol(gv(get, "ZH_CACHE_MAX_TTL")) : 86400;
    if (cmin > cmax) n = add(f, n, 1, "cache-min-above-max", "The cache minimum is above the maximum, so the maximum wins and the minimum is ignored.", NULL);
    long sync = atol(gv(get, "ZH_SYNC_INTERVAL")); if (sync > 0 && sync < 5) n = add(f, n, 1, "sync-too-fast", "A sync interval under 5 seconds makes the nodes talk constantly.", NULL);
    if (on(get, "ZH_TUNNEL_TRANSPARENT") && on(get, "ZH_TUNNEL_EXIT")) n = add(f, n, 2, "tunnel-both-roles", "Home (transparent) and exit roles are both on: traffic would leave and re-enter the same node.", NULL);
    if (on(get, "ZH_TUNNEL_TRANSPARENT") && !gv(get, "ZH_TUNNEL_PEER")[0]) n = add(f, n, 2, "transparent-no-peer", "The transparent tunnel has no ZH_TUNNEL_PEER to leave through.", NULL);
    if (on(get, "ZH_TUNNEL_EXIT") && !on(get, "ZH_TUNNEL")) n = add(f, n, 1, "exit-no-tunnel", "The exit role is on but ZH_TUNNEL is off.", NULL);
    { const char *cd = gv(get, "ZH_PIPE_CODEC"); int pipe_on = on(get, "ZH_PIPE"), known = !cd[0] || !strcmp(cd, "hybrid") || !strcmp(cd, "plain") || !strcmp(cd, "spiral8") || !strcmp(cd, "wave");
      if (!known) n = add(f, n, 2, "codec-unknown", "ZH_PIPE_CODEC '%s' is not hybrid, plain, spiral8 or wave: the daemon logs it and uses hybrid.", cd);
      if (known && cd[0] && strcmp(cd, "hybrid") && !pipe_on) n = add(f, n, 2, "codec-no-pipe", "A pipe codec is chosen but ZH_PIPE is off, so nothing is carried by it (it needs a restart to switch on).", NULL);
      if (pipe_on && !gv(get, "ZH_PEERS")[0] && !gv(get, "ZH_PIPE_PEERS")[0]) n = add(f, n, 2, "pipe-no-peers", "The pipe is on but there are no peers (ZH_PEERS or ZH_PIPE_PEERS) to open a session with.", NULL);
      if (pipe_on && !strcmp(cd, "wave")) n = add(f, n, 0, "wave-cost", "The wave codec costs about 3.0x the bytes on the wire (measured on loopback); it shapes bytes as waves, it does not shrink them.", NULL);
      if (pipe_on && !strcmp(cd, "spiral8")) n = add(f, n, 0, "spiral8-cost", "The Spiral8 codec costs about 2.3x the bytes on the wire (measured on loopback).", NULL);
      if (pipe_on && !strcmp(cd, "plain")) n = add(f, n, 0, "plain-cost", "The plain codec gives up the genome's savings (about 1.2x on the wire in the loopback test, against 0.9x hybrid on mixed traffic).", NULL);
      if (pipe_on) n = add(f, n, 0, "pipe-restart", "Switching the pipe on needs a restart; the codec itself changes live, and each end may use a different one.", NULL); }
    if (on(get, "ZH_SEAL") && !gv(get, "ZH_PEERS")[0] && !on(get, "ZH_TUNNEL")) n = add(f, n, 1, "seal-alone", "Sealing is on but there is no peer or tunnel to seal a link to.", NULL);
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



static const char *live_get_for(const char *k);
/* ---- availability: a preset is offered only if it will work flawlessly on THIS node; anything else is experimental ------------------------------------
 * Three reasons keep a preset out of the normal offer:
 *   1. the foresight check calls it a dud on this node (no peers, no onion key, ...);
 *   2. lockstep: it would change how this node talks to its peers (sealing, the pipe, converged peers) while peers or a tunnel exist. The peers would
 *      not change with it, so the links would be cut: that is what took a gateway down. Such a change has to be made on every node together;
 *   3. unverified: no end-to-end test has shown it working yet (the table below, filled from tests/battery.sh results; a preset not listed is verified).
 * The dashboard hides these unless Experimental mode is on, and /api/presets/apply refuses them unless exp=1. */
static const struct { const char *id, *why; } UNVER[] = {
    /* Forwarding (DoH), Forwarding (DoT) and Recursive + DNSSEC were tested on 2026-12-15 from a client behind a gateway: real names answered, and the
     * deliberately broken dnssec-failed.org was refused (SERVFAIL) with DNSSEC on, so they are verified and offered. */
};
static const char *unverified_why(const char *id) { for (size_t i = 0; i < sizeof UNVER / sizeof *UNVER; i++) if (!strcmp(UNVER[i].id, id)) return UNVER[i].why; return NULL; }
static int node_clustered(void) { const char *a = getenv("ZH_PEERS"), *b = getenv("ZH_PIPE_PEERS"), *c = getenv("ZH_TUNNEL"); return (a && *a) || (b && *b) || (c && *c && strcmp(c, "0")); }
static int zero_like(const char *v) { return !v || !*v || !strcmp(v, "0"); }
static const char *LOCK_KEYS[] = { "ZH_SEAL", "ZH_SEAL_PORT", "ZH_PIPE", "ZH_CONVERGE", "ZH_CONCEAL" };
/* the transport keys of a proposal that differ from what this node runs now, while it has peers or a tunnel: those need every node changed at once */
static int lockstep_diff(const state_t *s, char *names, size_t n) {
    int c = 0; if (names && n) names[0] = 0; if (!node_clustered()) return 0;
    for (size_t k = 0; k < sizeof LOCK_KEYS / sizeof *LOCK_KEYS; k++) { int i = key_ix(LOCK_KEYS[k]); if (i < 0) continue; const char *cur = getenv(LOCK_KEYS[k]), *p = s->v[i];
        int same = (zero_like(cur) && zero_like(p)) || (cur && !strcmp(cur, p)); if (!same) { c++; if (names && strlen(names) + strlen(LOCK_KEYS[k]) + 2 < n) { if (names[0]) strcat(names, ", "); strcat(names, LOCK_KEYS[k]); } } }
    return c;
}
static void st_current(state_t *s) { for (int i = 0; i < ND; i++) { const char *v = getenv(DEFAULTS[i].k); snprintf(s->v[i], sizeof s->v[i], "%s", v ? v : DEFAULTS[i].v); } }
/* returns 0 offered, 1 offered with a warning, 2 experimental; why says which */
static int preset_availability(int pi, char *why, size_t n) {
    why[0] = 0; const preset_t *p = &P[pi];
    const char *uv = unverified_why(p->id); if (uv) { snprintf(why, n, "%s", uv); return 2; }
    state_t s; st_current(&s); st_apply(&s, p);
    char names[160]; if (lockstep_diff(&s, names, sizeof names)) { snprintf(why, n, "It would change %s on this node while it has peers or a tunnel, and the peers would not change with it: the links would be cut. Make this change on every node at once (Experimental mode).", names); return 2; }
    g_model = &s; finding_t f[MAXF]; int c = zh_presets_check(live_get_for, f); g_model = NULL; int warn = 0;
    for (int q = 0; q < c; q++) { if (f[q].level == 2) { snprintf(why, n, "%s", f[q].msg); return 2; } if (f[q].level == 1) { if (!why[0]) snprintf(why, n, "%s", f[q].msg); warn = 1; } }
    return warn;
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
typedef struct { int ids[3], n, ach[NG], cover, level_dud, warns, score, nfix; state_t st; } cand_t;
struct fix_s;
static int repair_state(state_t *s, struct fix_s *fx, int *dud_left);
static void write_stack_fixes(zh_sb_t *sb, const int *ids, int n);
void zh_presets_suggest_json(zh_sb_t *sb, const int target[NG], int safe) {
    int need = 0; for (int g = 0; g < NG; g++) need += target[g];
    cand_t best[3]; int nb = 0;
    if (need > 0) {
        int usable[NP], nu = 0; for (int i = 0; i < NP; i++) if (!P[i].full && !(safe && g_avail && preset_availability(i, (char[300]){0}, 300) == 2)) usable[nu++] = i;
        for (int size = 1; size <= 3; size++) {
            int idx[3] = { 0, 0, 0 };
            for (int a = 0; a < nu; a++) for (int b = (size > 1 ? 0 : -1); b < (size > 1 ? nu : 0); b++) for (int c = (size > 2 ? 0 : -1); c < (size > 2 ? nu : 0); c++) {
                if (size > 1 && b == a) continue; if (size > 2 && (c == a || c == b)) continue;
                cand_t k; memset(&k, 0, sizeof k); idx[0] = usable[a]; if (size > 1) idx[1] = usable[b]; if (size > 2) idx[2] = usable[c]; k.n = size; memcpy(k.ids, idx, sizeof idx);
                st_overlay(&k.st, k.ids, size); if (safe) k.nfix = repair_state(&k.st, NULL, NULL);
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
        zh_sb_printf(sb, "],"); if (safe) write_stack_fixes(sb, k->ids, k->n); else zh_sb_printf(sb, "\"fixes\":[]"); zh_sb_printf(sb, "}");
    }
    zh_sb_printf(sb, "]}");
}


/* ---- the gamut: every stack of one, two or three presets, in every order, judged. Settings that end up identical are one entry (the first order that made them). ---------- */
static int repair_state(state_t *s, struct fix_s *fx, int *dud_left);
static void eval_stack(cand_t *k, const int *ids, int n, int safe) {
    memset(k, 0, sizeof *k); k->n = n; for (int i = 0; i < n; i++) k->ids[i] = ids[i];
    st_overlay(&k->st, k->ids, n);
    if (safe) k->nfix = repair_state(&k->st, NULL, NULL);       /* a blend that would be a dud is mended before it is judged: only what a dud needs changes */
    for (int q = 0; q < n; q++) if (part_survives(&k->st, k->ids[q])) for (int g = 0; g < NG; g++) if (PG[k->ids[q]][g] > k->ach[g]) k->ach[g] = PG[k->ids[q]][g];
    g_model = &k->st; finding_t f[MAXF]; int c = zh_presets_check(live_get_for, f); g_model = NULL;
    for (int q = 0; q < c; q++) { if (f[q].level == 2) k->level_dud = 1; else if (f[q].level == 1) k->warns++; }
}

/* ---- mending: every dud rule has a smallest change that removes it, so a blend can always be made usable ---------------------------------------------
 * The rules above say what is wrong; these say what to change. Only the settings a dud rule names are touched, never a setting that is merely a warning, and a
 * blend that is not a dud is left exactly as it is (so the four original presets, and every other preset, come through unchanged). Where the node itself
 * lacks something (peers, an onion key), the mending drops the part that needs it. The numbers that cannot make a dud (sync interval, cache lifetimes) are
 * free to tune within the ranges below, which is what makes the palette as wide as a continuum: any stack of presets, any value in range, never a dud. */
typedef struct fix_s { char key[28], from[44], to[44]; const char *id; } fix_t;
#define MAXFIX 16
static const char *fix_why(const char *id) {
    static const struct { const char *id, *why; } W[] = {
        { "dnssec-no-recursion", "DNSSEC only validates root-hints resolution, so Recursive was switched on." },
        { "no-resolver", "Nothing could answer a name, so Recursive was switched on." },
        { "mesh-no-peers", "This node has no peers, so mesh forwarding was dropped." },
        { "onion-no-key", "This node has no onion key, so the onion relay was dropped." },
        { "onion-hops-no-peers", "There are no peers to build circuits through, so circuits were switched off." },
        { "codec-unknown", "That codec does not exist; hybrid was used." },
        { "codec-no-pipe", "A codec needs the pipe, so the pipe was switched on." },
        { "pipe-no-peers", "The pipe needs a peer and there is none, so the pipe was switched off." },
        { "seal-no-port", "Sealing needs a port, so 9902 was chosen." },
        { "cache-min-above-max", "The cache minimum was above the maximum, so it was lowered to it." },
        { "sync-too-fast", "A sync interval under 5 seconds was raised to 5." },
    };
    for (size_t i = 0; i < sizeof W / sizeof *W; i++) if (!strcmp(W[i].id, id)) return W[i].why; return id;
}
static int fx_set(state_t *s, fix_t *fx, int n, const char *k, const char *v, const char *id) {
    int i = key_ix(k); if (i < 0 || !strcmp(s->v[i], v)) return n;
    if (fx && n < MAXFIX) { snprintf(fx[n].key, sizeof fx[n].key, "%s", k); snprintf(fx[n].from, sizeof fx[n].from, "%s", s->v[i]); snprintf(fx[n].to, sizeof fx[n].to, "%s", v); fx[n].id = id; }
    snprintf(s->v[i], sizeof s->v[i], "%s", v); return fx && n >= MAXFIX ? n : n + 1;
}
static int node_has_peers(void) { const char *a = getenv("ZH_PEERS"), *b = getenv("ZH_PIPE_PEERS"); return (a && *a) || (b && *b); }
static int repair_state(state_t *s, fix_t *fx, int *dud_left) {
    int n = 0;
    for (int round = 0; round < 12; round++) {
        g_model = s; finding_t f[MAXF]; int c = zh_presets_check(live_get_for, f); g_model = NULL; int before = n;
        for (int q = 0; q < c; q++) {
            const char *id = f[q].id;
            if (f[q].level == 2) {
                if (!strcmp(id, "dnssec-no-recursion") || !strcmp(id, "no-resolver")) n = fx_set(s, fx, n, "ZH_ITERATIVE", "1", id);
                else if (!strcmp(id, "mesh-no-peers")) n = fx_set(s, fx, n, "ZH_HDGL_UPSTREAM", "0", id);
                else if (!strcmp(id, "onion-no-key")) n = fx_set(s, fx, n, "ZH_ONION", "0", id);
                else if (!strcmp(id, "onion-hops-no-peers")) n = fx_set(s, fx, n, "ZH_ONION_HOPS", "0", id);
                else if (!strcmp(id, "codec-unknown")) n = fx_set(s, fx, n, "ZH_PIPE_CODEC", "hybrid", id);
                else if (!strcmp(id, "codec-no-pipe")) { if (node_has_peers()) n = fx_set(s, fx, n, "ZH_PIPE", "1", id); else n = fx_set(s, fx, n, "ZH_PIPE_CODEC", "hybrid", id); }
                else if (!strcmp(id, "pipe-no-peers")) { n = fx_set(s, fx, n, "ZH_PIPE", "0", id); n = fx_set(s, fx, n, "ZH_PIPE_CODEC", "hybrid", id); }
                else if (!strcmp(id, "seal-no-port")) n = fx_set(s, fx, n, "ZH_SEAL_PORT", "9902", id);
            } else if (f[q].level == 1) {         /* a number that makes no sense is tuned; a warning about the shape of the blend is left for the person to see */
                if (!strcmp(id, "cache-min-above-max")) { int mx = key_ix("ZH_CACHE_MAX_TTL"); n = fx_set(s, fx, n, "ZH_CACHE_MIN_TTL", mx >= 0 && s->v[mx][0] ? s->v[mx] : "86400", id); }
                else if (!strcmp(id, "sync-too-fast")) n = fx_set(s, fx, n, "ZH_SYNC_INTERVAL", "5", id);
            }
        }
        if (n == before) break;
    }
    if (dud_left) { g_model = s; finding_t f[MAXF]; int c = zh_presets_check(live_get_for, f); g_model = NULL; *dud_left = 0; for (int q = 0; q < c; q++) if (f[q].level == 2) *dud_left = 1; }
    return n;
}
static void write_fixes(zh_sb_t *sb, const fix_t *fx, int n) {
    zh_sb_printf(sb, "\"fixes\":[");
    for (int i = 0; i < n && i < MAXFIX; i++) { zh_sb_printf(sb, "%s{\"key\":", i ? "," : ""); zh_sb_json_str(sb, fx[i].key); zh_sb_printf(sb, ",\"from\":"); zh_sb_json_str(sb, fx[i].from); zh_sb_printf(sb, ",\"to\":"); zh_sb_json_str(sb, fx[i].to);
        zh_sb_printf(sb, ",\"rule\":"); zh_sb_json_str(sb, fx[i].id); zh_sb_printf(sb, ",\"why\":"); zh_sb_json_str(sb, fix_why(fx[i].id)); zh_sb_printf(sb, "}"); }
    zh_sb_printf(sb, "]");
}
static void write_stack_fixes(zh_sb_t *sb, const int *ids, int n) { state_t s; st_overlay(&s, ids, n); fix_t fx[MAXFIX]; int nf = repair_state(&s, fx, NULL); write_fixes(sb, fx, nf); }
static void write_state(zh_sb_t *sb, const state_t *s) {         /* "values": every managed setting; "settings": only those that differ from the defaults (a pruned blend) */
    zh_sb_printf(sb, "\"values\":{"); for (int i = 0; i < ND; i++) { zh_sb_printf(sb, "%s", i ? "," : ""); zh_sb_json_str(sb, DEFAULTS[i].k); zh_sb_printf(sb, ":"); zh_sb_json_str(sb, s->v[i]); }
    zh_sb_printf(sb, "},\"settings\":{"); int f1 = 1;
    for (int i = 0; i < ND; i++) if (strcmp(s->v[i], DEFAULTS[i].v)) { zh_sb_printf(sb, "%s", f1 ? "" : ","); f1 = 0; zh_sb_json_str(sb, DEFAULTS[i].k); zh_sb_printf(sb, ":"); zh_sb_json_str(sb, s->v[i]); }
    zh_sb_printf(sb, "}");
}
static void write_verdict(zh_sb_t *sb, const state_t *s) {
    g_model = s; finding_t f[MAXF]; int n = zh_presets_check(live_get_for, f); g_model = NULL; int v = verdict_of(f, n);
    zh_sb_printf(sb, "\"verdict\":\"%s\",\"findings\":[", v >= 3 ? "dud" : v == 2 ? "warn" : "ok");
    for (int i = 0; i < n; i++) { zh_sb_printf(sb, "%s{\"level\":%d,\"id\":", i ? "," : "", f[i].level); zh_sb_json_str(sb, f[i].id); zh_sb_printf(sb, ",\"msg\":"); zh_sb_json_str(sb, f[i].msg); zh_sb_printf(sb, "}"); }
    zh_sb_printf(sb, "]");
}
/* mend a proposal: every managed setting read through get (the daemon's own value where the proposal has none), made usable, with what changed and why */
void zh_presets_repair_json(zh_sb_t *sb, const char *(*get)(const char *)) {
    state_t s; for (int i = 0; i < ND; i++) { const char *v = get(DEFAULTS[i].k); snprintf(s.v[i], sizeof s.v[i], "%s", v ? v : DEFAULTS[i].v); }
    g_model = &s; finding_t f[MAXF]; int n0 = zh_presets_check(live_get_for, f); g_model = NULL; int was = verdict_of(f, n0);
    fix_t fx[MAXFIX]; int left = 0, nf = repair_state(&s, fx, &left);
    zh_sb_printf(sb, "{\"was\":\"%s\",\"mended\":%s,", was >= 3 ? "dud" : was == 2 ? "warn" : "ok", left ? "false" : "true"); write_fixes(sb, fx, nf); zh_sb_printf(sb, ","); write_state(sb, &s); zh_sb_printf(sb, ","); write_verdict(sb, &s); zh_sb_printf(sb, "}");
}
/* invent: a random stack of one to four presets in random order, free numbers tuned inside their safe ranges, mended, and kept only if it is not a dud. With a wanted
 * profile (any goal above 0) it tries many and keeps the one that covers the profile best. Always returns a usable blend. */
static unsigned rng_next(unsigned *r) { *r = *r * 1664525u + 1013904223u; return *r >> 8; }
void zh_presets_invent_json(zh_sb_t *sb, unsigned seed, const int target[NG]) {
    int need = 0; for (int g = 0; g < NG; g++) need += target[g];
    int usable[NP], nu = 0; for (int i = 0; i < NP; i++) if (!P[i].full && !(g_avail && preset_availability(i, (char[300]){0}, 300) == 2)) usable[nu++] = i;
    cand_t best, k; int have = 0; unsigned r = seed * 2654435761u + 12345u; int tries = need > 0 ? 120 : 1;
    for (int t = 0; t < tries || !have; t++) {
        if (t > 400) break;
        int size = 1 + (int)(rng_next(&r) % 4), ids[4], got = 0;
        while (got < size) { int c = usable[rng_next(&r) % nu], dup = 0; for (int q = 0; q < got; q++) if (ids[q] == c) dup = 1; if (!dup) ids[got++] = c; }
        memset(&k, 0, sizeof k); k.n = size > 3 ? 3 : size; for (int q = 0; q < k.n; q++) k.ids[q] = ids[q];
        st_defaults(&k.st); { int idl[4]; for (int q = 0; q < size; q++) idl[q] = ids[q]; state_t tmp; st_overlay(&tmp, idl, size); k.st = tmp; }
        k.n = size > 3 ? 3 : size;                    /* the stack kept for display is the first three; the settings are those of all four */
        { char b[24]; int i;
          if ((i = key_ix("ZH_SYNC_INTERVAL")) >= 0 && rng_next(&r) % 2) { snprintf(b, sizeof b, "%u", 5u + rng_next(&r) % 3596u); snprintf(k.st.v[i], sizeof k.st.v[i], "%s", b); }
          int mx = key_ix("ZH_CACHE_MAX_TTL"), mn = key_ix("ZH_CACHE_MIN_TTL"); unsigned cmax = 86400;
          if (mx >= 0 && rng_next(&r) % 2) { cmax = 300u + rng_next(&r) % 604500u; snprintf(b, sizeof b, "%u", cmax); snprintf(k.st.v[mx], sizeof k.st.v[mx], "%s", b); }
          if (mn >= 0 && rng_next(&r) % 2) { unsigned top = cmax / 2 < 3600u ? cmax / 2 : 3600u; snprintf(b, sizeof b, "%u", rng_next(&r) % (top + 1)); snprintf(k.st.v[mn], sizeof k.st.v[mn], "%s", b); } }
        k.nfix = repair_state(&k.st, NULL, NULL);
        { int idl[4]; for (int q = 0; q < size; q++) idl[q] = ids[q]; for (int q = 0; q < size; q++) if (part_survives(&k.st, idl[q])) for (int g = 0; g < NG; g++) if (PG[idl[q]][g] > k.ach[g]) k.ach[g] = PG[idl[q]][g]; }
        g_model = &k.st; finding_t f[MAXF]; int c = zh_presets_check(live_get_for, f); g_model = NULL; k.level_dud = 0; k.warns = 0; for (int q = 0; q < c; q++) { if (f[q].level == 2) k.level_dud = 1; else if (f[q].level == 1) k.warns++; }
        if (k.level_dud) continue;
        for (int g = 0; g < NG; g++) k.cover += k.ach[g] < target[g] ? k.ach[g] : target[g];
        k.score = need > 0 ? k.cover * 10 - 6 * k.warns - size : -k.warns;
        if (!have || k.score > best.score) { best = k; have = 1; k.n = k.n; memcpy(best.ids, ids, sizeof(int) * (size > 3 ? 3 : size)); best.n = size > 3 ? 3 : size; }
    }
    if (!have) { zh_sb_printf(sb, "{\"error\":\"no usable blend found\"}"); return; }
    zh_sb_printf(sb, "{\"stack\":["); for (int a = 0; a < best.n; a++) zh_sb_printf(sb, "%s%d", a ? "," : "", best.ids[a]);
    zh_sb_printf(sb, "],\"cover\":%d,\"achieved\":[", best.cover); for (int g = 0; g < NG; g++) zh_sb_printf(sb, "%s%d", g ? "," : "", best.ach[g]);
    zh_sb_printf(sb, "],"); write_state(sb, &best.st); zh_sb_printf(sb, ","); write_verdict(sb, &best.st); zh_sb_printf(sb, "}");
}
typedef struct { int total, ok, warn, dud, multi; } gamut_t;
#define GMAX 3000
static cand_t *gamut_run(gamut_t *gt, int safe) {
    cand_t *all = calloc(GMAX, sizeof *all); int na = 0; memset(gt, 0, sizeof *gt); if (!all) return NULL;
    int usable[NP], nu = 0; for (int i = 0; i < NP; i++) if (!P[i].full && !(safe && g_avail && preset_availability(i, (char[300]){0}, 300) == 2)) usable[nu++] = i;
    for (int size = 1; size <= 3; size++)
        for (int a = 0; a < nu; a++) for (int b = (size > 1 ? 0 : -1); b < (size > 1 ? nu : 0); b++) for (int c = (size > 2 ? 0 : -1); c < (size > 2 ? nu : 0); c++) {
            if (size > 1 && b == a) continue; if (size > 2 && (c == a || c == b)) continue;
            int ids[3] = { usable[a], size > 1 ? usable[b] : 0, size > 2 ? usable[c] : 0 }; cand_t k; eval_stack(&k, ids, size, safe);
            int dup = 0; for (int q = 0; q < na; q++) if (st_eq(&all[q].st, &k.st)) { dup = 1; break; }
            if (dup || na >= GMAX) continue; all[na++] = k;
            gt->total++; if (k.level_dud) gt->dud++; else if (k.warns) gt->warn++; else gt->ok++; if (size > 1) gt->multi++;
        }
    return all;
}
int zh_presets_gamut(int print) {
    gamut_t g; setenv("ZH_PEERS", "10.0.0.2", 0); cand_t *all = gamut_run(&g, 0); if (!all) return -1;
    if (print) { printf("%d distinct blends of up to three presets (every order): %d ok, %d with warnings, %d duds, %d of them mixing presets\n", g.total, g.ok, g.warn, g.dud, g.multi);
        for (int i = 0; i < g.total; i++) { printf("%-5s", all[i].level_dud ? "DUD" : all[i].warns ? "warn" : "ok"); for (int j = 0; j < all[i].n; j++) printf(" %s%s", j ? "+ " : "", P[all[i].ids[j]].id); printf("\n"); } }
    int duds = g.dud, tot = g.total; free(all); return print ? 0 : (tot > 0 ? duds : -1);
}
void zh_presets_gamut_json(zh_sb_t *sb, int safe) {
    gamut_t g; cand_t *all = gamut_run(&g, safe);
    int mended = 0; if (all) for (int i = 0; i < g.total; i++) mended += all[i].nfix > 0;
    zh_sb_printf(sb, "{\"mended\":%d,\"safe\":%d,\"total\":%d,\"ok\":%d,\"warn\":%d,\"dud\":%d,\"multi\":%d,\"blends\":[", mended, safe, g.total, g.ok, g.warn, g.dud, g.multi);
    int first = 1; if (all) for (int i = 0; i < g.total; i++) { if ((all[i].level_dud && safe) || all[i].n < 2) continue;   /* the usable mixed blends; the single presets are already dots */
        zh_sb_printf(sb, "%s{\"stack\":[", first ? "" : ","); first = 0; for (int j = 0; j < all[i].n; j++) zh_sb_printf(sb, "%s%d", j ? "," : "", all[i].ids[j]);
        zh_sb_printf(sb, "],\"fixes\":%d,\"verdict\":\"%s\",\"achieved\":[", all[i].nfix, all[i].level_dud ? "dud" : all[i].warns ? "warn" : "ok"); for (int q = 0; q < NG; q++) zh_sb_printf(sb, "%s%d", q ? "," : "", all[i].ach[q]); zh_sb_printf(sb, "]}"); }
    zh_sb_printf(sb, "]}"); free(all);
}


/* apply to this node: a preset by id, or a whole proposed state (a blend), computed here so the dashboard and the tests use one rule. Unless exp, a blend is
 * mended and anything that would cut this node off from its peers is left as it is; a preset that is not offered is refused. */
void zh_presets_apply_json(zh_sb_t *sb, const char *(*get)(const char *), const char *id, int exp) {
    state_t cur, want; st_current(&cur); fix_t fx[MAXFIX]; int nf = 0;
    if (id && *id) {
        int pi = -1; for (int i = 0; i < NP; i++) if (!strcmp(P[i].id, id)) pi = i;
        if (pi < 0) { zh_sb_printf(sb, "{\"ok\":false,\"error\":\"unknown preset\"}"); return; }
        char why[300]; int av = preset_availability(pi, why, sizeof why);
        if (av == 2 && !exp) { zh_sb_printf(sb, "{\"ok\":false,\"refused\":true,\"why\":"); zh_sb_json_str(sb, why); zh_sb_printf(sb, "}"); return; }
        want = cur; st_apply(&want, &P[pi]);
    } else {
        for (int i = 0; i < ND; i++) { const char *v = get(DEFAULTS[i].k); snprintf(want.v[i], sizeof want.v[i], "%s", v ? v : cur.v[i]); }
        if (!exp) {
            int left; nf = repair_state(&want, fx, &left);
            for (size_t k = 0; k < sizeof LOCK_KEYS / sizeof *LOCK_KEYS; k++) { int i = key_ix(LOCK_KEYS[k]); if (i < 0) continue; const char *c = getenv(LOCK_KEYS[k]); char cs[300]; snprintf(cs, sizeof cs, "%s", c ? c : DEFAULTS[i].v);
                if (node_clustered() && !((zero_like(c) && zero_like(want.v[i])) || !strcmp(cs, want.v[i]))) nf = fx_set(&want, fx, nf, LOCK_KEYS[k], cs, "lockstep"); }
            if (left) { zh_sb_printf(sb, "{\"ok\":false,\"refused\":true,\"why\":\"this combination cannot be made usable on this node\"}"); return; }
        }
    }
    zh_sb_printf(sb, "{\"ok\":true,\"applied\":["); int first = 1, restart = 0;
    for (int i = 0; i < ND; i++) if (strcmp(want.v[i], cur.v[i])) {
        int r = 0; if (zh_config_set(DEFAULTS[i].k, want.v[i], &r) == 0) { restart |= r; zh_sb_printf(sb, "%s{\"key\":", first ? "" : ","); first = 0; zh_sb_json_str(sb, DEFAULTS[i].k); zh_sb_printf(sb, ",\"from\":"); zh_sb_json_str(sb, cur.v[i]); zh_sb_printf(sb, ",\"to\":"); zh_sb_json_str(sb, want.v[i]); zh_sb_printf(sb, "}"); } }
    if (id && *id && !strcmp(id, "restore-all")) {       /* the node-layout settings the preset table does not manage: peers and the tunnel roles */
        static const char *CL[][2] = { { "ZH_TUNNEL", "0" }, { "ZH_TUNNEL_LISTEN", "" }, { "ZH_TUNNEL_PEER", "" }, { "ZH_TUNNEL_DEST", "" }, { "ZH_TUNNEL_TRANSPARENT", "0" },
            { "ZH_TUNNEL_EXIT", "0" }, { "ZH_TUNNEL_PULL", "0" }, { "ZH_TUNNEL_NAT_PEERS", "" }, { "ZH_PEERS", "" }, { "ZH_PIPE_PEERS", "" } };
        for (size_t k = 0; k < sizeof CL / sizeof *CL; k++) { const char *c = getenv(CL[k][0]); if (!c || strcmp(c, CL[k][1]) == 0) continue;
            int r = 0; if (zh_config_set(CL[k][0], CL[k][1], &r) == 0) { restart |= r; zh_sb_printf(sb, "%s{\"key\":", first ? "" : ","); first = 0; zh_sb_json_str(sb, CL[k][0]); zh_sb_printf(sb, ",\"from\":"); zh_sb_json_str(sb, c); zh_sb_printf(sb, ",\"to\":"); zh_sb_json_str(sb, CL[k][1]); zh_sb_printf(sb, "}"); } }
    }
    zh_sb_printf(sb, "],\"restart_required\":%s,", restart ? "true" : "false"); write_fixes(sb, fx, nf); zh_sb_printf(sb, "}");
}

int zh_presets_batch(void) {
    int fails = 0, pairs = 0;
    unsetenv("LN_CLUSTER_SECRET"); unsetenv("ZH_ONION_KEY");     /* the checks below build their own cases; a node's real secret would make the onion key derivable and hide the "Tor without a key" case */
    for (int i = 0; i < NP; i++) for (int k = 0; k < nkv(&P[i]); k++) if (key_ix(P[i].kv[k].k) < 0) { printf("FAIL %s sets %s, which is not a managed setting\n", P[i].id, P[i].kv[k].k); fails++; }
    printf("%s 1. %d presets in the table, every key they set is managed\n", fails ? "FAIL" : "PASS", NP);
    /* 1b: the apply step has all of them: every preset id is unique and every preset with a group-1 key sets only group-1 keys */
    { int ok = 1; for (int i = 0; i < NP; i++) { for (int j = i + 1; j < NP; j++) if (!strcmp(P[i].id, P[j].id)) ok = 0; for (int k = 0; k < nkv(&P[i]); k++) if (key_group(P[i].kv[k].k) != pgroup(&P[i])) { printf("FAIL  %s mixes DNS and transport settings\n", P[i].id); ok = 0; } }
      printf("%s 1b. preset ids are unique and no preset mixes the DNS and transport groups\n", ok ? "PASS" : "FAIL"); fails += !ok; }
    /* 2: for every ordered pair (a then b): in the same group the result equals b alone on a fresh baseline (nothing of a is left behind; transport presets instead stack); in different groups (DNS mode vs transport) each group
     *    is exactly what that preset alone leaves, so the two compose and neither undoes the other */
    int bad = 0;
    for (int a = 0; a < NP; a++) for (int b = 0; b < NP; b++) {
        state_t s, fa, fb; st_defaults(&s); st_defaults(&fa); st_defaults(&fb); st_apply(&s, &P[a]); st_apply(&s, &P[b]); st_apply(&fa, &P[a]); st_apply(&fb, &P[b]); pairs++;
        int ok = 1; for (int i = 0; i < ND; i++) { int g = key_group(DEFAULTS[i].k); const char *want = (P[b].full == 2) ? DEFAULTS[i].v : g == pgroup(&P[b]) ? fb.v[i] : g == pgroup(&P[a]) ? fa.v[i] : DEFAULTS[i].v;
            /* two transport presets (not Restore) stack: each sets only its own keys, so b leaves a's keys alone unless it sets the same key */
            if (pgroup(&P[a]) == 1 && pgroup(&P[b]) == 1 && !P[a].full && !P[b].full && g == 1) { int bset = 0; for (int j = 0; j < nkv(&P[b]); j++) if (!strcmp(P[b].kv[j].k, DEFAULTS[i].k)) bset = 1; want = bset ? fb.v[i] : fa.v[i]; }
            if (strcmp(s.v[i], want)) ok = 0; }
        if (!ok) { printf("FAIL  %s then %s leaves something of the first, or undoes the other group\n", P[a].id, P[b].id); bad++; }
    }
    printf("%s 2. all %d ordered pairs: same group leaves nothing of the first, different groups compose\n", bad ? "FAIL" : "PASS", pairs); fails += bad;
    /* 3: the whole table in a loop, twice, then Restore defaults and Transport off: back to the baseline */
    state_t s; st_defaults(&s); for (int r = 0; r < 2; r++) for (int i = 0; i < NP; i++) st_apply(&s, &P[i]);
    { state_t d; st_defaults(&d); for (int i = 0; i < NP; i++) if (P[i].full || !strcmp(P[i].id, "transport-off")) st_apply(&s, &P[i]); int ok = st_eq(&s, &d); printf("%s 3. every preset twice in a row, then Restore defaults and Transport off: back to the baseline\n", ok ? "PASS" : "FAIL"); fails += !ok; }
    /* 3b: the original presets never touch the transport settings: on a node with the pipe, seal and converge on, each DNS preset leaves them as they were */
    { int ok = 1; for (int i = 0; i < NP; i++) if (pgroup(&P[i]) == 0 && P[i].full != 2) { state_t t; st_defaults(&t); for (size_t k = 0; k < sizeof TKEYS / sizeof *TKEYS; k++) snprintf(t.v[key_ix(TKEYS[k])], sizeof t.v[0], "1"); state_t u = t; st_apply(&t, &P[i]);
          for (size_t k = 0; k < sizeof TKEYS / sizeof *TKEYS; k++) if (strcmp(t.v[key_ix(TKEYS[k])], u.v[key_ix(TKEYS[k])])) ok = 0; }
      printf("%s 3b. every DNS preset (the four originals, Mesh, Standalone, Tor, Restore) leaves a node's pipe, seal and converge settings as they were\n", ok ? "PASS" : "FAIL"); fails += !ok; }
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
    { setenv("ZH_PEERS", "10.0.0.2", 1); zh_sb_t sb; zh_sb_init(&sb); int tg[NG] = { 0, 0, 0, 0, 0, 0, 0, 3 };   /* the solver judges against the node it runs on: give the test node a peer */ zh_presets_suggest_json(&sb, tg, 1); int mesh_first = sb.p && strstr(sb.p, "\"suggestions\":[{\"stack\":[4]") != NULL; if (!mesh_first && sb.p) printf("      got: %.300s\n", sb.p); zh_sb_free(&sb);
      zh_sb_init(&sb); int t2[NG] = { 0, 0, 0, 0, 3, 3, 0, 0 }; zh_presets_suggest_json(&sb, t2, 1); int has = sb.p && strstr(sb.p, "\"suggestions\":[{") != NULL; zh_sb_free(&sb);
      zh_sb_init(&sb); int t3[NG] = { 0 }; zh_presets_suggest_json(&sb, t3, 1); int none = sb.p && strstr(sb.p, "\"suggestions\":[]") != NULL; zh_sb_free(&sb);
      int ids[2] = { 4, 3 }; state_t st; st_overlay(&st, ids, 2); int lost = !part_survives(&st, 4) && part_survives(&st, 3);
      printf("%s 10. solver: the mesh goal gets the Mesh preset first (%d), audits plus no third party get suggestions (%d), no target gets none (%d), a part overridden by a later one stops counting (%d)\n", mesh_first && has && none && lost ? "PASS" : "FAIL", mesh_first, has, none, lost); unsetenv("ZH_PEERS"); fails += !(mesh_first && has && none && lost); }
    /* 11: the gamut: every stack of up to three presets, in every order, judged; some are fine and some are duds */
    { setenv("ZH_PEERS", "10.0.0.2", 1); gamut_t g; cand_t *all = gamut_run(&g, 0); int ok = all && g.total > 100 && g.ok > 0 && g.dud > 0 && g.ok + g.warn + g.dud == g.total;
      int pw = 0; if (all) for (int i = 0; i < g.total; i++) if (all[i].n == 2 && !all[i].level_dud && pgroup(&P[all[i].ids[0]]) != pgroup(&P[all[i].ids[1]])) pw = 1;   /* a DNS preset and a transport preset together */
      printf("%s 11. the gamut: %d distinct blends of up to three presets in every order: %d ok, %d with warnings, %d duds; a DNS and a transport preset compose (%d)\n", ok && pw ? "PASS" : "FAIL", g.total, g.ok, g.warn, g.dud, pw); fails += !(ok && pw); free(all); unsetenv("ZH_PEERS"); }
    /* 12: mending and the palette: a blend that is not a dud is left as it is; every blend of up to three presets in every order can be mended into a usable one, with and without peers and a key;
     * and invented blends are never duds and are not the same blend twice (the free numbers are a continuum, so the palette has no end) */
    { static const char *K64 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"; int bad = 0;
      setenv("ZH_PEERS", "10.0.0.2", 1); setenv("ZH_ONION_KEY", K64, 1);
      int same = 1; for (int i = 0; i < NP; i++) { if (P[i].full) continue; state_t t; st_defaults(&t); st_apply(&t, &P[i]); state_t u = t; int left; if (repair_state(&u, NULL, &left) != 0 || !st_eq(&t, &u)) { printf("FAIL  mending changed preset %s\n", P[i].id); same = 0; } }
      gamut_t g1; cand_t *a1 = gamut_run(&g1, 1); int w = g1.total > 100 && g1.dud == 0; free(a1);
      unsetenv("ZH_PEERS"); unsetenv("ZH_ONION_KEY"); gamut_t g2; cand_t *a2 = gamut_run(&g2, 1); int nofixes = 0; if (a2) for (int i = 0; i < g2.total; i++) nofixes += a2[i].nfix > 0; int wo = g2.total > 50 && g2.dud == 0 && nofixes > 0; free(a2);
      setenv("ZH_PEERS", "10.0.0.2", 1); unsigned seen[400]; int ns = 0; int tg[NG] = { 0 };
      for (unsigned sd = 1; sd <= 300; sd++) { zh_sb_t sb; zh_sb_init(&sb); zh_presets_invent_json(&sb, sd, tg); if (!sb.p || strstr(sb.p, "\"verdict\":\"dud\"") || strstr(sb.p, "\"error\"")) bad++;
          else { unsigned h = 2166136261u; for (const char *c = sb.p; *c; c++) { h ^= (unsigned char)*c; h *= 16777619u; } int dup = 0; for (int q = 0; q < ns; q++) if (seen[q] == h) dup = 1; if (!dup && ns < 400) seen[ns++] = h; } zh_sb_free(&sb); }
      int tgt[NG] = { 0, 0, 0, 0, 3, 3 }; zh_sb_t sb2; zh_sb_init(&sb2); zh_presets_invent_json(&sb2, 7, tgt); int goal_ok = sb2.p && !strstr(sb2.p, "\"verdict\":\"dud\"") && !strstr(sb2.p, "\"error\""); zh_sb_free(&sb2);
      unsetenv("ZH_PEERS");
      int ok = same && w && wo && bad == 0 && ns > 250 && goal_ok;
      printf("%s 12. mending: presets that are not duds come through unchanged (%d); all %d blends of up to three presets mend to usable ones (%d duds left) with peers and %d without (%d duds left, %d needed a change); 300 invented blends: %d duds, %d distinct; one tuned toward a profile is usable (%d)\n", ok ? "PASS" : "FAIL", same, g1.total, g1.dud, g2.total, g2.dud, nofixes, bad, ns, goal_ok); fails += !ok; }
    puts(fails ? "FAILED" : "ALL PASSED"); return fails ? 1 : 0;
}
