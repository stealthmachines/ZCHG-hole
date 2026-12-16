/*
 * zh_sync.c - custom allow/deny list AND DHCP (v4 + v6) lease-state
 * replication between sinkhole nodes. Replaces gravity-sync / Orbital Sync
 * (ssh + rsync + sqlite copy) with signed ZCHG FILESWAP frames over the
 * existing HTTP front door:
 *
 *   - every entry carries a wall-clock mtime; merge is last-writer-wins
 *   - deletes are tombstones so they propagate instead of being resurrected
 *   - changes are pushed ~2 s after they happen; a full push repeats every
 *     ZH_SYNC_INTERVAL seconds (anti-entropy, heals missed pushes and new nodes)
 *   - frames are signed with LN_CLUSTER_SECRET (HMAC-SHA256) and replay-limited
 *     to a +/-30 s window by the receiving ZCHG front door
 *
 * Clocks must be roughly in sync (NTP) for last-writer-wins to behave.
 * Downloaded gravity lists are NOT shipped: every node fetches its own copy.
 *
 * DHCP lease replication (full lease-state replication, not just the pool
 * range) rides this exact same anti-entropy channel, not a new protocol:
 * "L" lines carry DHCPv4 leases (zh_dhcp_lease_merge()), "6" lines carry
 * DHCPv6 leases (zh_dhcp6_lease_merge()) - both last-writer-wins by mtime
 * with tombstone deletes, exactly like the "F"/"E" custom-list lines below.
 * This is what makes cluster DHCP failover real: a node taking over a dead
 * peer's folded pool slice (see zh_cluster.c) already has every lease that
 * peer had handed out, because it's been receiving these lines all along.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"
#include "zchg_transport.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SYNC_MAGIC      "ZHS2\n"
#define SYNC_MAGIC_V1   "ZHS1\n"
#define SYNC_CHUNK      5800            /* keeps header+frame under the front door's 8 KB read buffer */

static int    g_dirty;
static time_t g_dirty_since;

void zh_sync_mark_dirty(void) {
    if (!g_dirty) { g_dirty = 1; g_dirty_since = time(NULL); }
}

/* Push one chunk to one peer over the shared, pooled client path (the same
 * one gossip/tunnel/HDGL-forward already use) instead of hand-rolling a raw
 * socket + HMAC-sign + serialize + HTTP POST of our own - this used to be
 * its own parallel client, predating zchg_client_send_frame()'s connection
 * pooling and (since this session) its source-address bind fix, and the two
 * had quietly drifted apart. zchg_client_send_frame() only ever promised "a
 * well-formed response came back," not "the peer accepted it" (a 403
 * source-ip-mismatch or a 401 both still arrive as bytes) - see out_status,
 * added specifically so this function doesn't have to go back to parsing
 * raw HTTP itself to tell the difference, the way it used to. */
static int peer_post(uint32_t peer_ip, const uint8_t *payload, size_t plen) {
    if (!ZH.srv) return -1;
    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = ZCHG_FRAME_VERSION;
    f.header.type = zchg_FRAME_FILESWAP;
    f.header.strand_id = zchg_phi_tau_to_strand(zchg_compute_phi_tau("zh/custom", 9));
    f.header.source_ip = ZH.srv->local_ip;
    f.header.payload_len = (uint32_t)plen;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.payload = (uint8_t *)payload;
    f.payload_len = plen;

    zchg_frame_t *resp = NULL;
    int status = -1;
    int rc = zchg_client_send_frame(ZH.srv, peer_ip, ZH.peer_port, &f, &resp, &status);
    if (resp) { free(resp->payload); free(resp); }
    return (rc == 0 && (status == 200 || status == 204)) ? 0 : -1;
}

static void flush_chunk(zh_sb_t *sb) {
    if (sb->len <= strlen(SYNC_MAGIC)) return;
    for (int i = 0; i < ZH.peer_count; i++) {
        if (peer_post(ZH.peers[i], (const uint8_t *)sb->p, sb->len) == 0) ZH.sync_pushed++;
    }
}

void zh_sync_push_now(void) {
    g_dirty = 0;
    ZH.sync_last_push = time(NULL);
    if (ZH.peer_count == 0) return;

    zh_sb_t sb;
    zh_sb_init(&sb);
    zh_sb_printf(&sb, "%s", SYNC_MAGIC);
    for (int l = 0; l < 2; l++) {
        const zh_list_t *lst = zh_custom_get(l);
        for (size_t i = 0; lst && i < lst->n; i++) {
            const zh_entry_t *e = &lst->v[i];
            zh_sb_printf(&sb, "F\t%s\t%d\t%d\t%llu\t%u\t%s\t%s\n", l == ZH_LIST_DENY ? "deny" : "allow",
                         e->kind, e->deleted, (unsigned long long)e->mtime_ms, (unsigned)e->groups, e->domain, e->comment);
            if (sb.len >= SYNC_CHUNK) {
                flush_chunk(&sb);
                sb.len = 0;
                zh_sb_printf(&sb, "%s", SYNC_MAGIC);
            }
        }
    }
    /* DHCPv4 lease state - "L" lines, same anti-entropy cadence as the
     * custom lists above, so a peer that missed a push (or just joined)
     * catches up on the next full cycle, same as it does for lists. */
    for (size_t i = 0; i < zh_dhcp_lease_raw_count(); i++) {
        const zh_lease_t *le = zh_dhcp_lease_raw_get(i);
        if (!le) continue;
        char m[18], ip[INET_ADDRSTRLEN];
        zh_mac_str(le->mac, m);
        inet_ntop(AF_INET, &le->ip, ip, sizeof(ip));
        zh_sb_printf(&sb, "L\t%s\t%s\t%lld\t%d\t%d\t%d\t%llu\t%s\n", m, ip, (long long)le->expires, le->state,
                     le->is_static, le->deleted, (unsigned long long)le->mtime_ms, le->host);
        if (sb.len >= SYNC_CHUNK) {
            flush_chunk(&sb);
            sb.len = 0;
            zh_sb_printf(&sb, "%s", SYNC_MAGIC);
        }
    }
    /* DHCPv6 lease state - "6" lines, identical shape keyed by DUID+IAID. */
    for (size_t i = 0; i < zh_dhcp6_lease_raw_count(); i++) {
        const zh_lease6_t *le = zh_dhcp6_lease_raw_get(i);
        if (!le) continue;
        char duidhex[2 * ZH_DUID_MAX + 1], ip6[INET6_ADDRSTRLEN];
        zh_hex_str(le->duid, le->duid_len, duidhex, sizeof(duidhex));
        inet_ntop(AF_INET6, le->ip, ip6, sizeof(ip6));
        zh_sb_printf(&sb, "6\t%s\t%u\t%s\t%lld\t%d\t%d\t%d\t%llu\t%s\n", duidhex, (unsigned)le->iaid, ip6,
                     (long long)le->expires, le->state, le->is_static, le->deleted,
                     (unsigned long long)le->mtime_ms, le->host);
        if (sb.len >= SYNC_CHUNK) {
            flush_chunk(&sb);
            sb.len = 0;
            zh_sb_printf(&sb, "%s", SYNC_MAGIC);
        }
    }
    flush_chunk(&sb);
    zh_sb_free(&sb);
}

int zh_sync_apply(const uint8_t *payload, size_t len) {
    size_t ml = strlen(SYNC_MAGIC);
    if (!payload || len <= ml || (memcmp(payload, SYNC_MAGIC, ml) != 0 && memcmp(payload, SYNC_MAGIC_V1, ml) != 0)) return -1;
    char *copy = (char *)malloc(len - ml + 1);
    if (!copy) return -1;
    memcpy(copy, payload + ml, len - ml);
    copy[len - ml] = '\0';
    int applied = 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *fld[12] = {0};
        int n = 0;
        char *s2 = NULL;
        for (char *t = strtok_r(line, "\t", &s2); t && n < 12; t = strtok_r(NULL, "\t", &s2)) fld[n++] = t;
        if (n < 6) continue;
        int rc = 0;
        /* Host (the last field of both "L" and "6" lines) is allowed to be
         * empty - like "F"/"E"'s trailing comment field below, an empty
         * trailing field disappears entirely under strtok_r's "\t"
         * delimiter (consecutive/trailing delimiters collapse, so a blank
         * last field is never its own token), so it's treated as optional
         * rather than counted into the required field count. */
        if (strcmp(fld[0], "L") == 0 && n >= 8) {
            uint8_t mac[6]; struct in_addr a;
            if (zh_parse_mac(fld[1], mac) == 0 && inet_pton(AF_INET, fld[2], &a) == 1)
                rc = zh_dhcp_lease_merge(mac, a.s_addr, (time_t)atoll(fld[3]), atoi(fld[4]), atoi(fld[5]),
                                         n >= 9 ? fld[8] : "", strtoull(fld[7], NULL, 10), atoi(fld[6]), 1);
        } else if (strcmp(fld[0], "6") == 0 && n >= 9) {
            uint8_t duid[ZH_DUID_MAX]; size_t dlen; uint8_t ip6[16];
            if (zh_parse_hex(fld[1], duid, sizeof(duid), &dlen) == 0 && inet_pton(AF_INET6, fld[3], ip6) == 1)
                rc = zh_dhcp6_lease_merge(duid, (uint8_t)dlen, (uint32_t)strtoul(fld[2], NULL, 10), ip6,
                                          (time_t)atoll(fld[4]), atoi(fld[5]), atoi(fld[6]),
                                          n >= 10 ? fld[9] : "", strtoull(fld[8], NULL, 10), atoi(fld[7]), 1);
        } else {
            int list = strcmp(fld[1], "allow") == 0 ? ZH_LIST_ALLOW : ZH_LIST_DENY;
            if (strcmp(fld[0], "F") == 0 && n >= 7)
                rc = zh_custom_add(list, fld[6], atoi(fld[2]), (uint8_t)atoi(fld[5]), n >= 8 ? fld[7] : "", strtoull(fld[4], NULL, 10), atoi(fld[3]), 1);
            else if (strcmp(fld[0], "E") == 0)
                rc = zh_custom_add(list, fld[5], atoi(fld[2]) ? ZH_K_WILDCARD : ZH_K_EXACT, 0xFF, n >= 7 ? fld[6] : "", strtoull(fld[4], NULL, 10), atoi(fld[3]), 1);
        }
        if (rc == 1) applied++;
    }
    free(copy);
    ZH.sync_applied += (uint64_t)applied;
    return applied;
}

int zh_server_handle_sync_frame(const zchg_frame_t *frame) {
    if (!frame || !frame->payload) return 0;
    return zh_sync_apply(frame->payload, frame->payload_len) >= 0 ? 0 : -1;
}

int zh_sync_init(void) {
    g_dirty = 0;
    ZH.sync_last_push = time(NULL);
    return 0;
}

void zh_sync_tick(time_t now) {
    if (ZH.peer_count == 0) return;
    if ((g_dirty && now - g_dirty_since >= 2) ||
        (ZH.sync_interval > 0 && now - ZH.sync_last_push >= ZH.sync_interval)) {
        zh_sync_push_now();
    }
}
