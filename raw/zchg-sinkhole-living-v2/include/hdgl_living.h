/*
 * hdgl_living.h - the living, breathing HDGL lattice (analog-over-digital)
 *
 * Replaces the frozen C-port lattice (every strand weight fixed at 1, the
 * provisioner never called) with the design from the HDGL posts:
 *
 *   ANALOG  8 strand oscillators (Point .. Octacube), Kuramoto-coupled
 *           inside the node and across the cluster:
 *               dtheta_i/dt = omega_i + K_j/8 * sum_j sin(theta_j - theta_i)
 *                           + K_j * <sin(theta_peer_i - theta_i - G*dRank)>
 *           omega seed {1.618, 2.618, 3.618, 4.854, 5.618, 6.472, 7.854,
 *           8.314} * phi^-1, G = golden angle 2*pi/phi^2 (the counter-
 *           rotating double strand: peers lock golden-angle apart, not
 *           on top of each other). Each strand also carries a breath
 *           amplitude A_i that live metrics pluck and gamma_j damps,
 *           clamped at A_MAX = 3*phi^4.
 *
 *   LIFE    PLUCK -> SUSTAIN -> FINETUNE -> LOCK, K_j = 4*phi^(1-j),
 *           gamma_j = cf2*phi^(-j), cf2 = phi^-4/3, advancing when the
 *           coefficient of variation of the strand frequencies drops
 *           below phi^0, phi^-5, phi^-10 and falling back when it rises;
 *           a metric shock re-plucks the lattice.
 *
 *   LATTICE 32 slots (8 strands x 4): D_n(r) = sqrt(phi F_n 2^n P_n Omega_i)
 *           * r^k, Omega_i = 1/(phi^(i+1))^7 breathing with the strand
 *           phase, r = r_dim_i * (1 + A_i/A_MAX) * node quality, k=(n+1)/8.
 *
 *   DIGITAL bit_n = D_n(r) > sqrt(phi) -> 32-bit genome; provisioner
 *           NORM -> SCALE -> PHASESHIFT -> OMEGAMULT -> ENERGY -> FOLD256
 *           -> per-strand authority weights 1..100.
 *
 *   TAFEL   Xi = <Omega,[a:b],s> (hdgl_tafel.h) seeded from the cluster
 *           secret; FIRE every lattice tick (its psi atom feeds CH-0),
 *           AIR ratchets the epoch on every LOCK.
 */
#ifndef HDGL_LIVING_H
#define HDGL_LIVING_H

#include <stdint.h>
#include <stddef.h>
#include "hdgl_tafel.h"

#define HDGL_STRANDS        8
#define HDGL_SLOTS_PER      4
#define HDGL_SLOTS          (HDGL_STRANDS * HDGL_SLOTS_PER)

enum { HDGL_PLUCK = 0, HDGL_SUSTAIN = 1, HDGL_FINETUNE = 2, HDGL_LOCK = 3 };

typedef struct {
    /* Tafel core */
    hdgl_xi_t xi;
    uint64_t  fire_count;
    uint64_t  air_epoch;
    uint8_t   last_atom;

    /* analog strands */
    double    theta[HDGL_STRANDS];      /* phase, radians */
    double    omega[HDGL_STRANDS];      /* natural frequency, rad/s */
    double    vel[HDGL_STRANDS];        /* instantaneous dtheta/dt */
    double    amp[HDGL_STRANDS];        /* breath amplitude A_i */
    double    r_dim[HDGL_STRANDS];      /* recursion bias 0.3 .. 1.0 */
    int       stage;
    double    cv;                       /* frequency coefficient of variation */
    double    order_r;                  /* Kuramoto order parameter |<e^{i theta}>| */
    uint64_t  plucks, locks;

    /* lattice readout */
    double    dn[HDGL_SLOTS];
    uint32_t  genome;
    double    energy[HDGL_STRANDS];
    uint8_t   weight[HDGL_STRANDS];

    /* live metrics (EMAs) */
    double    lat_ema;                  /* upstream / service latency, ms */
    double    load_ema;                 /* events per second */
    double    storage_gb;
    double    quality;                  /* storage / latency efficiency, 0..1 */

    uint32_t  local_ip;                 /* rank seed for the golden-angle lock */
    uint64_t  t_ms;                     /* lattice clock (last integrated) */
    uint64_t  ticks;
    int       ready;
} hdgl_living_t;

/* One peer's view, as carried in the gossip tail (see zchg_gossip.c). */
typedef struct {
    uint32_t ip;
    double   theta[HDGL_STRANDS];       /* at t_ms, projected forward by vel */
    double   vel[HDGL_STRANDS];
    double   energy[HDGL_STRANDS];
    uint32_t genome;
    uint8_t  stage;
    uint64_t t_ms;
    int      valid;
} hdgl_peer_wave_t;

void   hdgl_living_init(hdgl_living_t *L, const void *secret, size_t secret_len, uint32_t local_ip);

/* Feed live measurements (any may be < 0 to leave unchanged). A jump in
 * latency or load beyond phi times its EMA plucks the lattice. */
void   hdgl_living_observe(hdgl_living_t *L, double latency_ms, double load_eps, double storage_gb);

/* Integrate the analog field up to now_ms, coupling to the given peers,
 * then read out the digital lattice. Returns the number of FIRE steps. */
int    hdgl_living_breathe(hdgl_living_t *L, const hdgl_peer_wave_t *peers, int n_peers, uint64_t now_ms);

/* A peer's phase on strand i projected to now_ms. */
double hdgl_peer_theta_at(const hdgl_peer_wave_t *p, int strand, uint64_t now_ms);

/* Authority score (0..100) of a node on a strand at the current phase:
 * the strand energy weighted by where its phase sits on the breath. */
double hdgl_living_score(const double energy[HDGL_STRANDS], double theta, int strand);

const char *hdgl_stage_name(int stage);

/* Geometric phi-tau of a DNS name (labels TLD-first, phi^depth weighted)
 * and its octave strand 0..7 - the design's classifier for names. */
double hdgl_phi_tau_name(const char *name, size_t len);
int    hdgl_strand_for_name(const char *name, size_t len);

/* Per-strand polytope geometry: alpha, vertex count, alpha-TTL. */
double hdgl_strand_alpha(int strand);
int    hdgl_strand_vertices(int strand);
double hdgl_strand_alpha_ttl(int strand, double base_ttl);   /* base * exp(-alpha * 13.057) */

#endif /* HDGL_LIVING_H */
