/*
 * zh_cluster.c - cluster-aware pool partitioning, shared by zh_dhcp.c
 * (DHCPv4) and zh_dhcp6.c (DHCPv6).
 *
 * This is the one piece of "take us back to our fundamentals" that both
 * DHCP servers needed and that used to live only inside zh_dhcp.c as
 * dhcp_recompute_scope(): every DHCP-capable node configures the SAME pool
 * identically (ZH_DHCP_RANGE / ZH_DHCP6_RANGE - same convention as
 * ZH_PEERS/ZH_UPSTREAMS elsewhere in this codebase), so each node
 * independently derives the SAME partition of it from purely local state
 * (ZH.peers[] + the lattice's own is_healthy flags, already maintained by
 * the existing gossip protocol - see zchg_gossip_evict_dead_peers() /
 * zchg_lattice_apply_gossip()) with no new wire protocol or handshake.
 *
 * All currently-healthy members (self included) are sorted by address and
 * the range is cut into that many contiguous, near-equal slices; this node
 * serves the slice at its own sorted rank. A dead member's slice folds into
 * the survivors on the next recompute and comes back when it's healthy
 * again - failover falls out of recomputing the same deterministic
 * partition over a smaller member set, rather than being a separate
 * takeover protocol.
 *
 * Deliberately NOT routed through zchg_lattice_get_strand_authority(): that
 * selector is a max-authority-weight winner-take-all pick (every strand
 * currently carries the same per-node weight - see
 * zchg_lattice_update_self_metrics()), not a true partition, so using it
 * here would collapse DHCP's N-way split down to a single node serving the
 * entire pool. This keeps DHCP's own, already-correct mechanism, merely
 * generalized to a 64-bit range so both IPv4 and IPv6 pools share it.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"
#include "zchg_lattice.h"

#include <stdlib.h>
#include <string.h>

#define CLUSTER_MAX_MEMBERS (ZCHG_MAX_PEERS + 1)

int zh_peer_is_healthy(uint32_t ip_net) {
    if (!ZH.srv) return 1;
    for (uint32_t i = 0; i < ZH.srv->lattice.peer_count; i++)
        if (ZH.srv->lattice.peers[i].ip_addr == ip_net) return ZH.srv->lattice.peers[i].is_healthy;
    return 1;   /* not yet heard from over gossip - assume healthy rather than starving the range */
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

void zh_cluster_slice(uint64_t range_start, uint64_t range_end,
                      uint64_t *out_slice_start, uint64_t *out_slice_end, int *out_member_count) {
    uint32_t members[CLUSTER_MAX_MEMBERS];
    int n = 0;
    uint32_t self_net = 0;
    if (ZH.self_addr.fam == 4) memcpy(&self_net, ZH.self_addr.b, 4);
    members[n++] = self_net;
    if (ZH.srv) {
        for (int i = 0; i < ZH.peer_count && n < CLUSTER_MAX_MEMBERS; i++) {
            if (ZH.peers[i] == self_net) continue;
            if (!zh_peer_is_healthy(ZH.peers[i])) continue;  /* dead node: its slice folds into the rest below */
            members[n++] = ZH.peers[i];
        }
    }
    qsort(members, (size_t)n, sizeof(uint32_t), u32_cmp);

    int my_rank = 0;
    for (int i = 0; i < n; i++) if (members[i] == self_net) { my_rank = i; break; }

    uint64_t total = range_end - range_start + 1;
    uint64_t per = total / (uint64_t)n;
    uint64_t extra = total % (uint64_t)n;          /* first `extra` slices get one additional address */
    uint64_t off = 0;
    for (int i = 0; i < my_rank; i++) off += per + (uint64_t)(i < (int)extra ? 1 : 0);
    uint64_t mine = per + (uint64_t)(my_rank < (int)extra ? 1 : 0);
    if (mine == 0) mine = 1;                       /* more members than addresses: everyone gets at least one slot */

    uint64_t s = range_start + off;
    uint64_t e = s + mine - 1;
    if (e > range_end) e = range_end;
    *out_slice_start = s;
    *out_slice_end = e;
    *out_member_count = n;
}
