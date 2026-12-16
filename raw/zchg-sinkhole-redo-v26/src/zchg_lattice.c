/*
 * zchg_lattice.c - Phi-Spiral Geometry Implementation
 *
 * Pure ZCHG strand architecture in C
 * - EMA-based latency smoothing
 * - Phi-spiral weight computation
 * - Phi-tau deterministic path routing
 * - Provisioner pipeline (NORM → SCALE → PHASESHIFT → OMEGAMULT → ENERGY → FOLD256)
 */

#define _GNU_SOURCE
#include "zchg_lattice.h"
#include <math.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* ============================================================================
 * Constants
 * ============================================================================ */

#define zchg_PHI_VALUE              1.618033988749894848204586834365638
#define zchg_FIBONACCI_SCALE        1.6180339887      /* For OMEGAMULT */

/* ============================================================================
 * EMA (Exponential Moving Average)
 * ============================================================================ */

double zchg_ema_update(double current_ema, double new_value) {
    if (current_ema < 0.001) {
        return new_value;  /* First measurement */
    }
    return ZCHG_EMA_ALPHA * new_value + (1.0 - ZCHG_EMA_ALPHA) * current_ema;
}

/* ============================================================================
 * Phi-Spiral Weight Computation
 * ============================================================================ */

/* Phi-spiral amplification: w(x) = x^1.2 */
double zchg_phi_amplify(double x) {
    if (x <= 0.0) return 0.0;
    return pow(x, 1.2);
}

/* Convert raw EMA/storage to strand weight (1-node A) */
uint8_t zchg_compute_strand_weight(double latency_ema, double storage_available) {
    /* Lower latency = higher weight
     * Higher storage = higher weight
     * Combined using phi-spiral function */

    double latency_norm = 1.0 / (1.0 + latency_ema / 50.0);  /* Normalize latency to [0, 1] */
    double storage_norm = fmin(storage_available / (1024.0 * 1024.0 * 1024.0), 1.0);  /* Storage in GB */

    double combined = (latency_norm * 0.6) + (storage_norm * 0.4);  /* 60% latency, 40% storage */
    double amplified = zchg_phi_amplify(combined);

    uint8_t weight = (uint8_t)(amplified * 100.0);
    if (weight < 1) weight = 1;  /* Floor to 1 (every healthy node gets traffic) */
    if (weight > node A) weight = 100;

    return weight;
}

/* ============================================================================
 * Phi-Tau Hash (Path → Strand Routing)
 * ============================================================================ */

/* FNV-1a hash with phi spiral */
uint64_t zchg_compute_phi_tau(const char *path, size_t path_len) {
    uint64_t hash = 0xcbf29ce484222325ULL;  /* FNV offset basis */
    const uint64_t phi_mult = 0x100000001b3ULL;  /* FNV prime */

    for (size_t i = 0; i < path_len; i++) {
        hash ^= (uint64_t)path[i];
        hash *= phi_mult;
        /* Phi-spiral rotation: rotate hash by golden angle */
        hash = ((hash << 13) | (hash >> 51)) ^ (uint64_t)(zchg_PHI_VALUE * 1e9);
    }

    return hash;
}

/* Map phi-tau to strand (0-7) */
uint8_t zchg_phi_tau_to_strand(uint64_t phi_tau) {
    /* Take lowest 3 bits: 0-7 */
    return (uint8_t)(phi_tau & 0x07);
}

/* Map phi-tau to authority node (round-robin over healthy peers) */
uint32_t zchg_phi_tau_to_authority(zchg_lattice_t *lattice, uint64_t phi_tau) {
    uint8_t strand = zchg_phi_tau_to_strand(phi_tau);
    return zchg_lattice_get_strand_authority(lattice, strand);
}

/* ============================================================================
 * Strand Authority Computation
 * ============================================================================ */

/* Wall-clock milliseconds: peers project each other's phases with it. */
static uint64_t lattice_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Current strand authority: the node - this one included - whose strand
 * energy, taken at where its phase now sits on the breath, is highest.
 * Peers are projected forward from their last gossiped wave, so authority
 * moves continuously as the strands rotate a golden angle apart. A peer
 * that has never sent a wave (an older node) competes on its gossiped
 * weight alone. */
uint32_t zchg_lattice_get_strand_authority(zchg_lattice_t *lattice, uint8_t strand_id) {
    if (strand_id >= zchg_STRAND_COUNT) return 0;
    uint64_t now = lattice_now_ms();

    uint32_t best = 0;
    double best_score = -1.0;
    if (lattice->self_wave.valid) {
        best = lattice->local_ip;
        best_score = hdgl_living_score(lattice->self_wave.energy, hdgl_peer_theta_at(&lattice->self_wave, strand_id, now), strand_id);
    } else if (lattice->living.ready) {
        best = lattice->local_ip;
        best_score = hdgl_living_score(lattice->living.energy, lattice->living.theta[strand_id], strand_id);
    }

    for (uint32_t i = 0; i < lattice->peer_count; i++) {
        zchg_peer_t *peer = &lattice->peers[i];
        if (!peer->is_healthy) continue;
        double score;
        if (peer->wave.valid) {
            score = hdgl_living_score(peer->wave.energy, hdgl_peer_theta_at(&peer->wave, strand_id, now), strand_id);
        } else {
            score = (double)peer->strands[strand_id].authority_weight / 100.0;
        }
        if (score > best_score || (score == best_score && peer->ip_addr > best)) {
            best_score = score;
            best = peer->ip_addr;
        }
    }
    return best;
}

/* ============================================================================
 * Lattice Updates
 * ============================================================================ */

/* Apply gossip message from peer */
int zchg_lattice_apply_gossip(zchg_lattice_t *lattice, uint32_t peer_ip, zchg_gossip_msg_t *msg) {
    /* Find or create peer entry */
    zchg_peer_t *peer = NULL;
    for (uint32_t i = 0; i < lattice->peer_count; i++) {
        if (lattice->peers[i].ip_addr == peer_ip) {
            peer = &lattice->peers[i];
            break;
        }
    }

    if (!peer && lattice->peer_count < zchg_MAX_PEERS) {
        peer = &lattice->peers[lattice->peer_count++];
        peer->ip_addr = peer_ip;
        peer->port = 8090;
        peer->is_healthy = 1;
    }

    if (!peer) return -1;  /* Too many peers */

    /* Update strand weights from gossip */
    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        peer->strands[i].authority_weight = msg->strand_weights[i];
    }

    peer->cluster_fingerprint = msg->cluster_fingerprint;
    peer->last_gossip_in = time(NULL);
    peer->is_healthy = 1;

    /* HDGL tail: the peer's wave, so our strands couple to its strands */
    if (msg->hdgl_magic == ZCHG_GOSSIP_HDGL_MAGIC && msg->hdgl_version == 1) {
        hdgl_peer_wave_t *w = &peer->wave;
        w->ip = peer_ip;
        w->genome = msg->genome;
        w->stage = msg->stage;
        w->t_ms = msg->t_ms;
        for (int i = 0; i < zchg_STRAND_COUNT; i++) {
            w->theta[i] = (double)msg->theta_q[i] * (6.283185307179586 / 65536.0);
            w->vel[i] = msg->vel[i];
            w->energy[i] = msg->energy[i];
        }
        w->valid = 1;
    }
    peer->failed_checks = 0;

    return 0;
}

/* Update self metrics: feed the living lattice (it plucks itself on a
 * shock) and publish its current weights. */
int zchg_lattice_update_self_metrics(zchg_lattice_t *lattice, double latency_ms, double storage_available) {
    hdgl_living_observe(&lattice->living, latency_ms, -1.0, storage_available / (1024.0 * 1024.0 * 1024.0));
    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        lattice->my_strands[i].latency_ema = zchg_ema_update(lattice->my_strands[i].latency_ema, latency_ms);
        lattice->my_strands[i].storage_available = storage_available;
        lattice->my_strands[i].authority_weight = lattice->living.weight[i];
        lattice->my_strands[i].last_update = time(NULL);
    }
    return 0;
}

/* ============================================================================
 * Cluster Fingerprint
 * ============================================================================ */

uint32_t zchg_lattice_compute_fingerprint(zchg_lattice_t *lattice) {
    /* The cluster fingerprint is the superposition of every live genome:
     * this node's 32-bit D_n(r) word XOR the genomes its peers breathe. */
    uint32_t fp = lattice->self_wave.valid ? lattice->self_wave.genome
                : (lattice->living.ready ? lattice->living.genome : 0xFFFF0000u);
    for (uint32_t i = 0; i < lattice->peer_count; i++) {
        if (!lattice->peers[i].is_healthy) continue;
        fp ^= lattice->peers[i].wave.valid ? lattice->peers[i].wave.genome : lattice->peers[i].cluster_fingerprint;
    }
    lattice->cluster_fingerprint = fp;
    return fp;
}

uint32_t zchg_fingerprint_hamming_distance(uint32_t fp1, uint32_t fp2) {
    uint32_t xor = fp1 ^ fp2;
    uint32_t distance = 0;
    while (xor) {
        distance += xor & 1;
        xor >>= 1;
    }
    return distance;
}

/* ============================================================================
 * PROVISIONER Pipeline
 * ============================================================================ */

void zchg_provisioner_norm(zchg_lattice_t *lattice) {
    /* Normalize latencies to [0, 1] range */
    double min_latency = 999999.0, max_latency = 0.0;

    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        double lat = lattice->my_strands[i].latency_ema;
        if (lat < min_latency) min_latency = lat;
        if (lat > max_latency) max_latency = lat;
    }

    if (max_latency <= min_latency) return;

    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        double normalized = (lattice->my_strands[i].latency_ema - min_latency) / (max_latency - min_latency);
        lattice->my_strands[i].latency_ema = normalized;
    }
}

void zchg_provisioner_scale(zchg_lattice_t *lattice) {
    /* Apply phi-spiral amplification */
    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        double amplified = zchg_phi_amplify(lattice->my_strands[i].latency_ema);
        lattice->my_strands[i].authority_weight = (uint8_t)(amplified * 100.0);
    }
}

void zchg_provisioner_phaseshift(zchg_lattice_t *lattice, uint64_t cycle) {
    (void)lattice;
    /* Rotate strand authority based on cycle (round-robin effect) */
    uint8_t shift = (cycle % zchg_STRAND_COUNT);
    /* Shift can be applied here if needed for dynamic rebalancing */
    (void)shift;
}

void zchg_provisioner_omegamult(zchg_lattice_t *lattice) {
    /* Fibonacci-weighted stabilization */
    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        double fib_factor = (i % 2 == 0) ? 1.0 : zchg_FIBONACCI_SCALE;
        lattice->my_strands[i].authority_weight = (uint8_t)(lattice->my_strands[i].authority_weight * fib_factor);
    }
}

void zchg_provisioner_energy(zchg_lattice_t *lattice) {
    (void)lattice;
    /* Energy is already computed as authority_weight */
}

void zchg_provisioner_fold256(zchg_lattice_t *lattice) {
    /* Fold to 32-bit fingerprint */
    zchg_lattice_compute_fingerprint(lattice);
}

/* One breath of the living lattice: integrate the analog field (coupled
 * to every peer's projected wave), FIRE the Tafel core, read out D_n(r),
 * the genome and the provisioner weights, and fold the fingerprint. */
int zchg_provisioner_run(zchg_lattice_t *lattice, uint64_t cycle) {
    (void)cycle;
    static hdgl_peer_wave_t waves[zchg_MAX_PEERS];
    int n = 0;
    for (uint32_t i = 0; i < lattice->peer_count; i++) {
        if (lattice->peers[i].is_healthy && lattice->peers[i].wave.valid) waves[n++] = lattice->peers[i].wave;
    }
    if (!hdgl_living_breathe(&lattice->living, waves, n, lattice_now_ms())) return 0;
    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++)
        lattice->my_strands[i].authority_weight = lattice->living.weight[i];
    lattice->cycle_number++;
    lattice->last_cycle = time(NULL);
    zchg_lattice_compute_fingerprint(lattice);
    return 1;
}

/* ============================================================================
 * My Strands (Authority Assignment)
 * ============================================================================ */

int zchg_lattice_compute_my_strands(zchg_lattice_t *lattice, uint8_t *out_strands, uint8_t *out_count) {
    uint8_t count = 0;

    for (uint8_t i = 0; i < zchg_STRAND_COUNT; i++) {
        uint32_t authority = zchg_lattice_get_strand_authority(lattice, i);
        if (authority == lattice->local_ip) {
            out_strands[count++] = i;
        }
    }

    *out_count = count;
    return count > 0 ? 0 : -1;
}

/* ============================================================================
 * Omega-TTL Model
 * ============================================================================ */

uint32_t zchg_compute_omega_ttl(uint8_t strand_id, uint64_t cycle) {
    (void)cycle;
    /* TTL_k = TTL_BASE * exp(-alpha_k * SPIRAL_PERIOD)
     * Contracting strands (alpha < 0) cache longer
     * Expanding strands (alpha > 0) refresh faster */

    #define zchg_TTL_BASE 3600  /* 1 hour */

    double alpha = -0.1 + (strand_id * 0.025);  /* Vary by strand */
    double ttl = zchg_TTL_BASE * exp(-alpha * zchg_SPIRAL_PERIOD);

    return (uint32_t)ttl;
}
