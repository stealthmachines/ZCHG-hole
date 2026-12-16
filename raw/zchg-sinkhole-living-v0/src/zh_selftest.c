/*
 * zh_selftest.c - `zchg_daemon --selftest` (Phase 5): a single command an
 * operator or a systemd ExecStartPre can run to catch a bad config, a
 * port conflict, or a broken cluster secret BEFORE the daemon is relied
 * on to actually block/forward production DNS traffic.
 *
 * This deliberately runs the REAL zh_init() - same env vars, same socket
 * binds (DNS, DHCP, admin TLS) - rather than a separate parse-only path
 * that could drift from what startup actually does. It never enters the
 * event loop and never calls zh_drop_privileges(); process exit() right
 * after releases every fd it opened, so nothing is left bound behind.
 */
#include "zchg_hole.h"
#include "zchg_ch0.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

int zh_selftest(zchg_transport_server_t *srv) {
    int all_ok = 1;

    printf("[selftest] zchg-hole %s\n", ZH_VERSION);

    if (zh_init(srv) != 0) {
        printf("[selftest] config + socket bind: FAIL (see errors above)\n");
        return 1;
    }
    printf("[selftest] config + socket bind: PASS\n");
    printf("[selftest]   DNS: port %u, bind4 '%s', bind6 '%s'\n",
           ZH.dns_port, ZH.dns_bind4[0] ? ZH.dns_bind4 : "(off)", ZH.dns_bind6[0] ? ZH.dns_bind6 : "(off)");
    printf("[selftest]   resolution: %d upstream(s), iterative %s, local DNSSEC validation %s\n",
           ZH.up_count, ZH.iter_mode ? "ON" : "off", ZH.dnssec_enabled ? "ON" : "off");
    if (ZH.up_count == 0 && !ZH.iter_mode) {
        printf("[selftest]   WARNING: no upstreams and iterative resolution is off - every query will SERVFAIL\n");
        all_ok = 0;
    }
    printf("[selftest]   blocking: mode %s, %zu list entries loaded\n",
           ZH.block_mode == ZH_BLOCK_NXDOMAIN ? "nxdomain" : ZH.block_mode == ZH_BLOCK_IP ? "ip" : "null",
           ZH.grav_count);
    printf("[selftest]   cluster: %d peer(s) configured, sync interval %ds, admin TLS port %d\n",
           ZH.peer_count, ZH.sync_interval, ZH.admin_tls_port);

    /* Live round-trip of the exact signing path real cluster traffic uses
     * (HMAC over header+payload, plus the CH-0 carrier stamp folded into
     * header.reserved before signing - see zchg_ch0.h) against a
     * throwaway HEALTH frame. Catches a bad/missing LN_CLUSTER_SECRET or
     * a broken build before any real peer ever sees a signature failure. */
    zchg_frame_t f;
    memset(&f, 0, sizeof(f));
    f.header.version = ZCHG_FRAME_VERSION;
    f.header.type = zchg_FRAME_HEALTH;
    f.header.timestamp = (uint64_t)time(NULL) * 1000ULL;
    f.header.reserved = (uint32_t)zchg_ch0_stamp(&srv->ch0);
    int signed_ok = zchg_hmac_sign_frame(&f, srv->cluster_secret, srv->secret_len) == 0;
    int verified_ok = signed_ok && zchg_hmac_verify_frame(&f, srv->cluster_secret, srv->secret_len) == 0;
    printf("[selftest]   cluster HMAC + CH-0 sign/verify round-trip: %s\n", verified_ok ? "PASS" : "FAIL");
    if (!verified_ok) all_ok = 0;

    printf("[selftest] %s\n", all_ok ? "all checks passed" : "one or more checks FAILED - see above");
    return all_ok ? 0 : 1;
}
