/* hdgl_living.c - see include/hdgl_living.h */
#include "hdgl_living.h"

#include <math.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#define PHI        1.6180339887498948482
#define PHI_INV    0.6180339887498948482
#define SQRT_PHI   1.2720196495140689643
#define TWO_PI     6.2831853071795864769
#define GOLDEN     2.3999632297286533222          /* 2*pi/phi^2, radians */
#define A_MAX      (3.0 * PHI * PHI * PHI * PHI)   /* 3*phi^4 */
#define CF2        (1.0 / (3.0 * PHI * PHI * PHI * PHI))   /* phi^-4 / 3 */
#define N_FUND     4.0
#define SUBSTEP_S  0.02                            /* Spiral8 timer tick */
#define SPIRAL_PERIOD 13.057

static const double OMEGA_SEED[HDGL_STRANDS] = { 1.618, 2.618, 3.618, 4.854, 5.618, 6.472, 7.854, 8.314 };

/* Spiral8 geometry table: (alpha, vertex count), Point .. Octacube */
static const double STRAND_ALPHA[HDGL_STRANDS] = {
    0.015269, 0.008262, 0.110649, -0.083485, 0.025847, -0.045123, 0.067891, 0.012345
};
static const int STRAND_VERTS[HDGL_STRANDS] = { 1, 2, 3, 4, 5, 12, 14, 16 };

static double g_fib[HDGL_SLOTS + 2];
static double g_prime[HDGL_SLOTS + 1];
static double g_e_ref = 1.0;
static int    g_tables;

static void build_tables(void) {
    if (g_tables) return;
    g_fib[0] = 0; g_fib[1] = 1;
    for (int n = 2; n < HDGL_SLOTS + 2; n++) g_fib[n] = g_fib[n - 1] + g_fib[n - 2];
    int count = 0;
    for (int c = 2; count < HDGL_SLOTS; c++) {
        int is_p = 1;
        for (int d = 2; d * d <= c; d++) if (c % d == 0) { is_p = 0; break; }
        if (is_p) g_prime[++count] = c;
    }
    g_tables = 1;
}

/* ---- Tafel seed --------------------------------------------------------- */

void hdgl_tafel_seed(hdgl_xi_t *xi, const void *secret, size_t secret_len) {
    static const char info[] = "HDGL-TAFEL-P6";
    uint8_t zero_salt[32] = {0}, prk[32], okm[32];
    unsigned int len = 32;
    HMAC(EVP_sha256(), zero_salt, sizeof(zero_salt), (const uint8_t *)secret, secret_len, prk, &len);
    uint8_t msg[sizeof(info) - 1 + 1];
    memcpy(msg, info, sizeof(info) - 1);
    msg[sizeof(info) - 1] = 0x01;
    len = 32;
    HMAC(EVP_sha256(), prk, 32, msg, sizeof(msg), okm, &len);

    int k = 2 + okm[0] % 64;                      /* orbit position: (F_{k+1}, F_k) */
    int64_t fa = 1, fb = 0;                        /* (F_1, F_0) */
    for (int i = 0; i < k; i++) { int64_t t = fa + fb; fb = fa; fa = t; }
    xi->a = fa; xi->b = fb;
    uint64_t s = 0;
    for (int i = 0; i < 8; i++) s |= (uint64_t)okm[8 + i] << (8 * i);
    xi->s = s % HDGL_MERSENNE_61;
    if (xi->s < 3) xi->s = 3;                      /* Lucas seed L_2 = 3 */
}

/* ---- geometry ------------------------------------------------------------ */

double hdgl_strand_alpha(int strand) { return STRAND_ALPHA[strand & 7]; }
int    hdgl_strand_vertices(int strand) { return STRAND_VERTS[strand & 7]; }
double hdgl_strand_alpha_ttl(int strand, double base_ttl) {
    double t = base_ttl * exp(-STRAND_ALPHA[strand & 7] * SPIRAL_PERIOD);
    return t < 0.5 ? 0.5 : t;
}

double hdgl_phi_tau_name(const char *name, size_t len) {
    while (len && name[len - 1] == '.') len--;
    double tau = 0.0;
    int depth = 0;
    size_t end = len;
    while (end > 0) {                              /* walk labels TLD-first */
        size_t start = end;
        while (start > 0 && name[start - 1] != '.') start--;
        unsigned sum = 0;
        for (size_t i = start; i < end; i++) sum += (unsigned char)name[i];
        double intra = (double)(sum % 1000) / 1000.0;
        tau += pow(PHI, depth) * (depth + intra);
        depth++;
        if (start == 0) break;
        end = start - 1;
    }
    return tau;
}

int hdgl_strand_for_name(const char *name, size_t len) {
    double t = hdgl_phi_tau_name(name, len);
    int k = (int)t;
    return k > 7 ? 7 : (k < 0 ? 0 : k);
}

const char *hdgl_stage_name(int stage) {
    static const char *n[] = { "PLUCK", "SUSTAIN", "FINETUNE", "LOCK" };
    return (stage >= 0 && stage < 4) ? n[stage] : "?";
}

/* ---- lattice readout ------------------------------------------------------ */

static double strand_omega(int i) { return 1.0 / pow(PHI, 7.0 * (i + 1)); }   /* 1/(phi^(i+1))^7 */

static double dn_r(int n, double omega, double r) {
    double k = (n + 1) / 8.0;
    double v = PHI * g_fib[n] * ldexp(1.0, n) * g_prime[n] * omega;
    return sqrt(v) * pow(r, k);
}

static double strand_energy_raw(const double *dn, int strand, double r_dim, double quality) {
    /* provisioner: NORM -> SCALE -> PHASESHIFT -> OMEGAMULT -> ENERGY */
    double e = 0.0;
    for (int j = 0; j < HDGL_SLOTS_PER; j++) {
        int n = strand * HDGL_SLOTS_PER + j;
        double om = strand_omega(strand);
        e += log1p(dn[n]) * (r_dim + 0.25) * (om * 2.0 * (0.5 + quality)) / om;
    }
    return e;
}

static void readout(hdgl_living_t *L) {
    for (int i = 0; i < HDGL_STRANDS; i++) {
        double breath = (1.0 + cos(L->theta[i])) * 0.5;
        double om = strand_omega(i) * (PHI_INV + breath);
        double r = L->r_dim[i] * (1.0 + L->amp[i] / A_MAX) * (0.5 + L->quality);
        for (int j = 0; j < HDGL_SLOTS_PER; j++) {
            int n = i * HDGL_SLOTS_PER + j + 1;            /* 1-indexed slot */
            L->dn[n - 1] = dn_r(n, om, r);
        }
    }
    uint32_t g = 0;
    for (int n = 0; n < HDGL_SLOTS; n++) if (L->dn[n] > SQRT_PHI) g |= 1u << n;
    L->genome = g;
    /* FOLD256: energy per strand -> phi-amplified authority weight 1..100 */
    for (int i = 0; i < HDGL_STRANDS; i++) {
        L->energy[i] = strand_energy_raw(L->dn, i, L->r_dim[i], L->quality);
        double x = L->energy[i] / g_e_ref;
        if (x < 0) x = 0;
        double w = pow(x, 1.2) * 100.0;
        L->weight[i] = (uint8_t)(w < 1 ? 1 : (w > 100 ? 100 : w));
    }
}

double hdgl_living_score(const double energy[HDGL_STRANDS], double theta, int strand) {
    double breath = (1.0 + cos(theta)) * 0.5;
    return energy[strand & 7] * (PHI_INV + breath);
}

double hdgl_peer_theta_at(const hdgl_peer_wave_t *p, int strand, uint64_t now_ms) {
    double dt = now_ms > p->t_ms ? (double)(now_ms - p->t_ms) / 1000.0 : 0.0;
    return fmod(p->theta[strand] + p->vel[strand] * dt, TWO_PI);
}

/* ---- life ------------------------------------------------------------------ */

void hdgl_living_init(hdgl_living_t *L, const void *secret, size_t secret_len, uint32_t local_ip) {
    build_tables();
    memset(L, 0, sizeof(*L));
    hdgl_tafel_seed(&L->xi, secret, secret_len);
    L->local_ip = local_ip;
    /* each node enters the spiral at its own golden-angle offset */
    double ip_phase = fmod((double)(local_ip % 7919u) * GOLDEN, TWO_PI);
    for (int i = 0; i < HDGL_STRANDS; i++) {
        L->omega[i] = OMEGA_SEED[i] * PHI_INV;
        L->theta[i] = fmod(ip_phase + i * GOLDEN + hdgl_theta_radians(hdgl_omega_to_theta(&L->xi)), TWO_PI);
        L->vel[i] = L->omega[i];
        L->r_dim[i] = 0.3 + 0.1 * i;
        L->amp[i] = A_MAX * PHI_INV;              /* born plucked */
    }
    L->stage = HDGL_PLUCK;
    L->quality = 0.5;
    L->lat_ema = 0.0;
    L->storage_gb = 1.0;

    /* reference energy: strand H fully breathing at full quality */
    hdgl_living_t ref = *L;
    ref.quality = 1.0;
    for (int i = 0; i < HDGL_STRANDS; i++) { ref.theta[i] = 0.0; ref.amp[i] = A_MAX; }
    g_e_ref = 1.0;
    readout(&ref);
    double emax = 0;
    for (int i = 0; i < HDGL_STRANDS; i++) if (ref.energy[i] > emax) emax = ref.energy[i];
    g_e_ref = emax > 0 ? emax : 1.0;

    readout(L);
    L->ready = 1;
}

static void pluck(hdgl_living_t *L, double strength) {
    for (int i = 0; i < HDGL_STRANDS; i++) {
        L->amp[i] += strength * A_MAX * PHI_INV;
        if (L->amp[i] > A_MAX) L->amp[i] = A_MAX;
    }
    L->stage = HDGL_PLUCK;
    L->plucks++;
}

void hdgl_living_observe(hdgl_living_t *L, double latency_ms, double load_eps, double storage_gb) {
    if (!L->ready) return;
    const double a = 0.25;
    if (latency_ms >= 0) {
        if (L->lat_ema > 0 && latency_ms > L->lat_ema * PHI && latency_ms - L->lat_ema > 5.0)
            pluck(L, fmin(1.0, (latency_ms / L->lat_ema - 1.0) / PHI));
        L->lat_ema = L->lat_ema <= 0 ? latency_ms : a * latency_ms + (1 - a) * L->lat_ema;
    }
    if (load_eps >= 0) {
        if (L->load_ema > 1.0 && load_eps > L->load_ema * PHI * PHI)
            pluck(L, fmin(1.0, (load_eps / L->load_ema - 1.0) / (PHI * PHI * PHI)));
        L->load_ema = L->load_ema <= 0 ? load_eps : a * load_eps + (1 - a) * L->load_ema;
    }
    if (storage_gb >= 0) L->storage_gb = storage_gb;
    /* resource efficiency r = storage / latency, squashed to 0..1 */
    double lat = L->lat_ema > 1.0 ? L->lat_ema : 1.0;
    double eff = L->storage_gb / lat;
    L->quality = eff / (1.0 + eff);
}

int hdgl_living_breathe(hdgl_living_t *L, const hdgl_peer_wave_t *peers, int n_peers, uint64_t now_ms) {
    if (!L->ready) return 0;
    if (L->t_ms == 0) L->t_ms = now_ms;
    double span = now_ms > L->t_ms ? (double)(now_ms - L->t_ms) / 1000.0 : 0.0;
    if (span > 5.0) span = 5.0;
    int steps = (int)(span / SUBSTEP_S);
    if (steps <= 0) return 0;

    for (int s = 0; s < steps; s++) {
        uint64_t t_ms = L->t_ms + (uint64_t)((s + 1) * SUBSTEP_S * 1000.0);
        double K = N_FUND * pow(PHI, 1 - L->stage);
        double gamma = CF2 * pow(PHI, -L->stage);
        double next[HDGL_STRANDS];
        for (int i = 0; i < HDGL_STRANDS; i++) {
            double inner = 0.0;
            for (int j = 0; j < HDGL_STRANDS; j++) if (j != i) inner += sin(L->theta[j] - L->theta[i]);
            double outer = 0.0;
            int np = 0;
            for (int p = 0; p < n_peers; p++) {
                if (!peers[p].valid) continue;
                /* double strand: peers lock a golden angle apart, the
                 * higher address leading, the lower trailing */
                double lag = peers[p].ip > L->local_ip ? GOLDEN : -GOLDEN;
                outer += sin(hdgl_peer_theta_at(&peers[p], i, t_ms) - L->theta[i] - lag);
                np++;
            }
            double v = L->omega[i] + (K / HDGL_STRANDS) * inner + (np ? K * outer / np : 0.0);
            L->vel[i] = v;
            next[i] = fmod(L->theta[i] + v * SUBSTEP_S, TWO_PI);
            if (next[i] < 0) next[i] += TWO_PI;
            L->amp[i] -= gamma * L->amp[i] * SUBSTEP_S;
        }
        memcpy(L->theta, next, sizeof(next));
    }
    L->t_ms += (uint64_t)(steps * SUBSTEP_S * 1000.0);

    /* order parameter and frequency spread */
    double cr = 0, ci = 0, mean = 0, var = 0;
    for (int i = 0; i < HDGL_STRANDS; i++) { cr += cos(L->theta[i]); ci += sin(L->theta[i]); mean += L->vel[i]; }
    mean /= HDGL_STRANDS;
    for (int i = 0; i < HDGL_STRANDS; i++) var += (L->vel[i] - mean) * (L->vel[i] - mean);
    L->order_r = sqrt(cr * cr + ci * ci) / HDGL_STRANDS;
    L->cv = fabs(mean) > 1e-9 ? sqrt(var / HDGL_STRANDS) / fabs(mean) : 1.0;

    /* lifecycle: inhale toward LOCK, exhale when the spread grows */
    static const double cv_gate[3] = { 1.0, 0.09016994374947425, 0.00813061875578 };  /* phi^0, phi^-5, phi^-10 */
    if (L->stage < HDGL_LOCK && L->cv < cv_gate[L->stage]) {
        L->stage++;
        if (L->stage == HDGL_LOCK) {
            L->locks++;
            hdgl_air_jump(&L->xi);                  /* epoch ratchet */
            L->air_epoch++;
        }
    } else if (L->stage > HDGL_PLUCK && L->cv > cv_gate[L->stage - 1] * PHI) {
        L->stage--;
    }

    /* Tafel: one FIRE per breath */
    L->last_atom = hdgl_fire_step(&L->xi);
    L->fire_count++;
    hdgl_tafel_fold(&L->xi);

    readout(L);
    L->ticks++;
    return 1;
}
