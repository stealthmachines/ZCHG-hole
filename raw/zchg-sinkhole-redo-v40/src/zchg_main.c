/*
 * zchg_main.c - ZCHG v0.6 Main Entry Point
 *
 * Pure C daemon with:
 * - Async I/O transport (50K+ → 200K+ req/sec)
 * - Phi-spiral strand geometry
 * - Per-peer connection pooling (96%+ reuse)
 * - Gossip protocol with binary encoding
 * - Fileswap distributed filesystem
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>

#include "zchg_core.h"
#include "zchg_transport.h"
#include "zchg_lattice.h"
#include "zchg_hole.h"

/* Global server instance (for signal handlers) */
static zchg_transport_server_t *g_server = NULL;
static zchg_event_loop_t *g_loop = NULL;
static volatile int g_running = 1;

/* ============================================================================
 * Signal Handlers
 * ============================================================================ */

void zchg_handle_sigterm(int sig) {
    (void)sig;
    fprintf(stderr, "[ZCHG] SIGTERM received, shutting down...\n");
    g_running = 0;
    if (g_loop) {
        zchg_event_loop_break(g_loop);
    }
}

void zchg_handle_sighup(int sig) {
    (void)sig;
    zh_request_reload();
    /* Config reload logic would go here */
}

/* ============================================================================
 * Configuration Loading
 * ============================================================================ */

int zchg_load_config(zchg_config_t *cfg) {
    /* Load from environment variables */
    const char *local_node = getenv("LN_LOCAL_NODE");
    const char *cluster_secret = getenv("LN_CLUSTER_SECRET");

    if (!local_node) {
        fprintf(stderr, "Error: LN_LOCAL_NODE not set\n");
        return -1;
    }

    if (!cluster_secret) {
        fprintf(stderr, "Error: LN_CLUSTER_SECRET not set\n");
        return -1;
    }

    cfg->local_node_ip = (char *)local_node;
    cfg->cluster_secret = (char *)cluster_secret;
    cfg->dry_run = 0;
    cfg->simulation_mode = getenv("LN_SIMULATION") ? atoi(getenv("LN_SIMULATION")) : 0;

    return 0;
}

/* ============================================================================
 * Initialization
 * ============================================================================ */

int zchg_init() {
    /* Load configuration */
    zchg_config_t config;
    memset(&config, 0, sizeof(config));

    if (zchg_load_config(&config) != 0) {
        return -1;
    }

    /* Create server */
    g_server = zchg_server_create(&config);
    if (!g_server) {
        fprintf(stderr, "Error: Failed to create server\n");
        return -1;
    }

    /* Create event loop */
    g_loop = zchg_event_loop_create();
    if (!g_loop) {
        fprintf(stderr, "Error: Failed to create event loop\n");
        zchg_server_destroy(g_server);
        return -1;
    }

    /* Start listening */
    if (zchg_server_listen(g_server, g_loop) != 0) {
        fprintf(stderr, "Error: Failed to start listening\n");
        zchg_event_loop_destroy(g_loop);
        zchg_server_destroy(g_server);
        return -1;
    }

    /* DNS sinkhole (binds its privileged sockets, then drops privileges) */
    if (zh_init(g_server) != 0) {
        fprintf(stderr, "Error: sinkhole init failed\n");
        zchg_event_loop_destroy(g_loop);
        zchg_server_destroy(g_server);
        return -1;
    }
    zh_drop_privileges();

    return 0;
}

/* ============================================================================
 * Main Loop
 * ============================================================================ */

int main(int argc, char *argv[]) {
    if (argc > 1 && strcmp(argv[1], "--presets-test") == 0) return zh_presets_batch();
    if (argc > 1 && strcmp(argv[1], "--presets-gamut") == 0) { zh_presets_gamut(1); return 0; }
    if (argc > 1 && strcmp(argv[1], "--presets-invent") == 0) { int tg[9] = { 0 }; zh_sb_t sb; zh_sb_init(&sb); zh_presets_invent_json(&sb, argc > 2 ? (unsigned)strtoul(argv[2], NULL, 10) : 1u, tg); if (sb.p) puts(sb.p); zh_sb_free(&sb); return 0; }
    if (argc > 1 && strcmp(argv[1], "--presets-space") == 0) { zh_presets_space(1); return 0; }
    if (argc > 1 && strcmp(argv[1], "--presets-json") == 0) { zh_sb_t sb; zh_sb_init(&sb); zh_presets_json(&sb); if (sb.p) puts(sb.p); zh_sb_free(&sb); return 0; }
    if (argc > 1 && strcmp(argv[1], "--onion-key") == 0) return zh_onion_print_key();
    if (argc > 1 && (strcmp(argv[1], "--selftest") == 0 || strcmp(argv[1], "-t") == 0)) {
        zh_recover_boot();   /* counts this start while a change is on trial: a configuration the self test refuses still gets put back (zh_recover.c) */
        zchg_config_t config;
        memset(&config, 0, sizeof(config));
        if (zchg_load_config(&config) != 0) return 1;
        g_server = zchg_server_create(&config);
        if (!g_server) { fprintf(stderr, "[selftest] failed to create server\n"); return 1; }
        g_loop = zchg_event_loop_create();
        if (!g_loop || zchg_server_listen(g_server, g_loop) != 0) {
            printf("[selftest] cluster peer listener bind (port %u): FAIL\n", g_server->port);
            if (g_loop) zchg_event_loop_destroy(g_loop);
            zchg_server_destroy(g_server);
            return 1;
        }
        printf("[selftest] cluster peer listener bind (port %u): PASS\n", g_server->port);
        int rc = zh_selftest(g_server);
        zchg_event_loop_destroy(g_loop);
        zchg_server_destroy(g_server);
        return rc;
    }

    /* Install signal handlers */
    signal(SIGTERM, zchg_handle_sigterm);
    signal(SIGINT, zchg_handle_sigterm);
    signal(SIGHUP, zchg_handle_sighup);
    signal(SIGPIPE, SIG_IGN);

    printf("ZCHG v0.6 - Pure C High-Performance Living Network\n");
    printf("Initializing...\n");

    /* Initialize */
    if (zchg_init() != 0) {
        fprintf(stderr, "Error: Initialization failed\n");
        return 1;
    }

    char local_ip_text[64];
    struct in_addr addr;
    addr.s_addr = g_server->local_ip;
    snprintf(local_ip_text, sizeof(local_ip_text), "%s", inet_ntoa(addr));
    printf("Server started. Local: %s:%d\n", local_ip_text, g_server->port);
    printf("Simulation mode: %s\n",
           g_server->lattice.last_cycle > 0 ? "OFF (live)" : "ON (dry-run)");
    printf("Waiting for connections...\n");

    /* Run event loop */
    if (zchg_event_loop_run(g_loop) != 0) {
        fprintf(stderr, "Error: Event loop failed\n");
    }

    /* Cleanup */
    printf("\nShutting down...\n");
    zh_shutdown();
    zchg_event_loop_destroy(g_loop);
    zchg_server_destroy(g_server);

    printf("Goodbye.\n");
    return 0;
}

/* ============================================================================
 * Placeholder Functions (To Be Implemented)
 * ============================================================================ */

/* Server creation stub */
zchg_transport_server_t* zchg_server_create(zchg_config_t *cfg) {
    zchg_transport_server_t *server = (zchg_transport_server_t *)malloc(sizeof(*server));
    if (!server) return NULL;

    memset(server, 0, sizeof(*server));
    server->cluster_secret = cfg->cluster_secret;
    server->secret_len = strlen(cfg->cluster_secret);
    zchg_ch0_init(&server->ch0, server->cluster_secret, server->secret_len);
    server->port = getenv("LN_HTTP_PORT") ? (uint16_t)atoi(getenv("LN_HTTP_PORT")) : 8080;
    if (server->port == 0) {
        server->port = 8080;
    }
    server->local_ip = inet_addr(cfg->local_node_ip);
    server->lattice.local_ip = server->local_ip;
    server->lattice.port = server->port;
    server->started_at = time(NULL);

    for (uint8_t strand = 0; strand < zchg_STRAND_COUNT; strand++) {
        server->lattice.my_strands[strand].strand_id = strand;
        server->lattice.my_strands[strand].authority_weight = 1;
        server->lattice.my_strands[strand].latency_ema = 50.0;
    }

    /* The living lattice: seeded from the cluster secret, entered at this
     * node's own golden-angle offset, breathing from the first tick. */
    hdgl_living_init(&server->lattice.living, server->cluster_secret, server->secret_len, server->local_ip);
    for (uint8_t strand = 0; strand < zchg_STRAND_COUNT; strand++)
        server->lattice.my_strands[strand].authority_weight = server->lattice.living.weight[strand];
    server->lattice.cluster_fingerprint = server->lattice.living.genome;

    return server;
}

void zchg_server_destroy(zchg_transport_server_t *server) {
    if (server) {
        free(server);
    }
}
