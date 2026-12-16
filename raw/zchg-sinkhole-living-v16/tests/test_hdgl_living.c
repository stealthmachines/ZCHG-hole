#define _GNU_SOURCE
/* tests/test_hdgl_living.c - Tafel core (P6/P7) and living-lattice checks.
 * The Tafel checks follow the correctness section of hdgl_p7_benchmark.c. */
#include "hdgl_living.h"
#include "hdgl_wire.h"
#include "hdgl_residual.h"
#include "hdgl_step.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_fail, g_pass;
#define CHECK(name, cond) do { if (cond) { g_pass++; printf("  PASS %s\n", name); } \
                               else { g_fail++; printf("  FAIL %s\n", name); } } while (0)

int main(void) {
    printf("Tafel core\n");
    /* WATER undoes FIRE */
    hdgl_xi_t x = { 5, 3, 1 }, y = x;
    hdgl_fire_step(&y); hdgl_water_unstep(&y);
    CHECK("P6 WATER round trip", y.a == x.a && y.b == x.b);

    /* AIR^-1 undoes AIR on the lattice, and recovers s up to sign */
    hdgl_xi_t z = { 8, 5, 1234567 }, w = z;
    hdgl_air_jump(&w); hdgl_air_unstep(&w);
    int s_ok = (w.s == z.s) || (w.s == HDGL_MERSENNE_61 - z.s);
    CHECK("P7 AIR inverse round trip", w.a == z.a && w.b == z.b && s_ok);

    /* square root mod p = 2^61-1 via (p+1)/4 */
    int sq_ok = 1;
    for (uint64_t v = 0; v < 10000; v++) {
        uint64_t t = hdgl_mod_mul61(v, v);
        uint64_t r = hdgl_mod_pow61(t, HDGL_P61_SQRT_EXP);
        if (hdgl_mod_mul61(r, r) != t) { sq_ok = 0; break; }
    }
    CHECK("P7 modular square root (10000 squares)", sq_ok);

    /* psi atom index always within the 85-atom library */
    int range_ok = 1;
    for (int64_t a = -1000; a <= 1000; a++)
        for (int64_t b = -7; b <= 7; b++) {
            hdgl_xi_t q = { a, b, 1 };
            if (hdgl_psi_atom_index(&q) >= HDGL_ATOM_COUNT) range_ok = 0;
        }
    CHECK("P7 psi atom range [0,84]", range_ok);

    hdgl_xi_t one = { 1, 0, 1 };
    CHECK("EARTH trinity at (1,0)", hdgl_trinity_valid(&one));
    CHECK("dual vantage oracle at (1,0), N_E = 1", hdgl_oracle_collapse(&one, 1));

    /* seeded state sits on the unit-norm orbit; FIRE keeps it there */
    hdgl_xi_t seed;
    hdgl_tafel_seed(&seed, "secret", 6);
    int orbit_ok = hdgl_trinity_valid(&seed);
    for (int i = 0; i < 500 && orbit_ok; i++) { hdgl_fire_step(&seed); hdgl_tafel_fold(&seed); orbit_ok = hdgl_trinity_valid(&seed); }
    CHECK("seeded Xi stays on N = +/-1 through 500 FIREs", orbit_ok);

    printf("Living lattice\n");
    hdgl_living_t L;
    hdgl_living_init(&L, "secret", 6, 0x0100007F);
    CHECK("born plucked", L.stage == HDGL_PLUCK && L.ready);
    uint32_t g0 = L.genome;
    double th0 = L.theta[0];
    uint64_t t = 1000000;
    int stages_seen = 0;
    for (int i = 0; i < 120; i++) {
        hdgl_living_observe(&L, 20.0 + (i % 7), 10.0, 100.0);
        hdgl_living_breathe(&L, NULL, 0, t);
        t += 1000;
        stages_seen |= 1 << L.stage;
    }
    CHECK("strands advance their phase", fabs(L.theta[0] - th0) > 1e-6);
    CHECK("lifecycle leaves PLUCK", (stages_seen & ~1) != 0);
    CHECK("genome is a live 32-bit word", L.genome != 0);
    int w_ok = 1;
    for (int i = 0; i < HDGL_STRANDS; i++) if (L.weight[i] < 1 || L.weight[i] > node A) w_ok = 0;
    CHECK("provisioner weights within 1..100", w_ok);
    CHECK("one FIRE per breath", L.fire_count == L.ticks);
    (void)g0;

    uint64_t plucks = L.plucks;
    hdgl_living_observe(&L, 500.0, -1, -1);     /* latency shock */
    CHECK("a latency shock plucks the lattice", L.plucks == plucks + 1 && L.stage == HDGL_PLUCK);

    /* two coupled lattices pull toward a golden-angle offset */
    hdgl_living_t A, B;
    hdgl_living_init(&A, "secret", 6, 0x0100007F);
    hdgl_living_init(&B, "secret", 6, 0x0200007F);
    hdgl_peer_wave_t wa = {0}, wb = {0};
    t = 5000000;
    for (int i = 0; i < 300; i++) {
        wa.ip = A.local_ip; wb.ip = B.local_ip;
        wa.t_ms = A.t_ms ? A.t_ms : t; wb.t_ms = B.t_ms ? B.t_ms : t;
        memcpy(wa.theta, A.theta, sizeof(wa.theta)); memcpy(wa.vel, A.vel, sizeof(wa.vel));
        memcpy(wb.theta, B.theta, sizeof(wb.theta)); memcpy(wb.vel, B.vel, sizeof(wb.vel));
        wa.valid = wb.valid = 1;
        hdgl_living_breathe(&A, &wb, 1, t);
        hdgl_living_breathe(&B, &wa, 1, t);
        t += 1000;
    }
    double d = fmod(B.theta[0] - A.theta[0] + 4 * M_PI, 2 * M_PI);
    printf("  info: strand 0 offset between coupled nodes = %.4f rad (golden angle 2.3999)\n", d);
    CHECK("coupled nodes keep distinct phases", fabs(d) > 0.05 && fabs(d - 2 * M_PI) > 0.05);

    printf("Names on the spiral\n");
    CHECK("TLD sits on strand 0", hdgl_strand_for_name("com", 3) == 0);
    int s2 = hdgl_strand_for_name("example.com", 11);
    CHECK("second-level name on strands 1..3", s2 >= 1 && s2 <= 3);
    CHECK("deep name on strand 7", hdgl_strand_for_name("ads.tracker.example.com", 23) == 7);
    CHECK("Tetrahedron (contracting) caches longer than base", hdgl_strand_alpha_ttl(3, 3600) > 3600);

    printf("Tafel wire (P6/P7 CHUNK_256)\n");
    {
        static const char sec[] = "wire-test-secret";
        hdgl_wire_t tx, rx;
        hdgl_wire_init(&tx, sec, sizeof sec - 1, 42);
        hdgl_wire_init(&rx, sec, sizeof sec - 1, 42);
        uint8_t msg[245], f[HDGL_WIRE_FRAME], out[HDGL_WIRE_PAYLOAD];
        for (int i = 0; i < 245; i++) msg[i] = (uint8_t)(i * 7);
        int ok = 1;
        for (int i = 0; i < 3000 && ok; i++) {             /* crosses two AIR ratchets */
            size_t n = (size_t)(i % 246);
            hdgl_wire_seal(&tx, msg, n, f);
            int got = hdgl_wire_open(&rx, f, out);
            ok = got == (int)n && memcmp(out, msg, n) == 0;
        }
        CHECK("3000 frames round trip through two AIR epochs", ok);
        uint8_t dup[HDGL_WIRE_FRAME]; memcpy(dup, f, sizeof f);
        CHECK("a repeated frame is recognised and dropped", hdgl_wire_open(&rx, dup, out) == -2);
        for (int i = 0; i < 5; i++) hdgl_wire_seal(&tx, msg, 10, f);   /* 4 frames lost */
        CHECK("WATER sweep finds the frame after 4 lost ones", hdgl_wire_open(&rx, f, out) == 10 && rx.sweeps == 1);
        hdgl_wire_seal(&tx, msg, 10, f);
        f[HDGL_WIRE_HEADER + 3] ^= 1;
        CHECK("a tampered payload does not authenticate", hdgl_wire_open(&rx, f, out) == -1);
        /* Xi must keep moving after AIR: no two frames under the same state */
        hdgl_wire_t mv; hdgl_wire_init(&mv, sec, sizeof sec - 1, 7);
        hdgl_xi_t prev = mv.xi; int moving = 1;
        for (int i = 0; i < 5000 && moving; i++) {
            hdgl_wire_seal(&mv, msg, 1, f);
            moving = !(mv.xi.a == prev.a && mv.xi.b == prev.b && mv.xi.s == prev.s);
            prev = mv.xi;
        }
        CHECK("Xi never stalls on one state across 4 AIR epochs", moving);
        hdgl_wire_t other; hdgl_wire_init(&other, "wrong", 5, 42);
        hdgl_wire_seal(&other, msg, 10, f);
        CHECK("a frame from another secret does not authenticate", hdgl_wire_open(&rx, f, out) == -1);
    }

    printf("Predictive residual inside the wire\n");
    {
        static const char sec[] = "resid-test-secret";
        hdgl_tunnel_t etx, erx; hdgl_resid_dec_t dec; memset(&dec, 0, sizeof dec);
        hdgl_tunnel_init(&etx, sec, sizeof sec - 1, 9, 512);
        hdgl_tunnel_init(&erx, sec, sizeof sec - 1, 9, 512);
        hdgl_wire_t wt, wr;
        hdgl_wire_init(&wt, sec, sizeof sec - 1, 9);
        hdgl_wire_init(&wr, sec, sizeof sec - 1, 9);
        size_t N = 200000;
        uint8_t *src = malloc(N), *dst = malloc(N + 70000), *coded = malloc(N * 2);
        for (size_t i = 0; i < N; i++) src[i] = i < N / 2 ? (uint8_t)(rand() & 0xFF) : 0;   /* half noise, half zeros */
        size_t clen = 0;
        for (size_t off = 0; off < N; ) {                    /* odd-sized reads, as a socket gives them */
            size_t take = (off * 7 + 1001) % 5000 + 1; if (take > N - off) take = N - off;
            clen += hdgl_resid_encode(&etx, src + off, take, coded + clen, N * 2 - clen);
            off += take;
        }
        size_t got = 0; int ok = 1; size_t frames = 0;
        for (size_t off = 0; off < clen && ok; frames++) {
            uint8_t f[HDGL_WIRE_FRAME], p[HDGL_WIRE_PAYLOAD];
            off += hdgl_wire_seal(&wt, coded + off, clen - off, f);
            int len = hdgl_wire_open(&wr, f, p);
            long k = len < 0 ? -1 : hdgl_resid_decode(&erx, &dec, p, (size_t)len, dst + got, N + 70000 - got);
            if (k < 0) ok = 0; else got += (size_t)k;
        }
        CHECK("200 KB through residual + wire arrives byte for byte", ok && got == N && memcmp(src, dst, N) == 0);
        printf("  info: %zu stream bytes -> %zu coded -> %zu frames (%.1f%% on the wire)\n", N, clen, frames, 100.0 * frames * HDGL_WIRE_FRAME / N);
        CHECK("zeros half costs almost nothing", frames * HDGL_WIRE_FRAME < N * 0.6);
        free(src); free(dst); free(coded);
        hdgl_tunnel_free(&etx); hdgl_tunnel_free(&erx);
    }

    printf("STEP words on ladder ticks\n");
    {
        int peel_ok = 1;
        for (int v = 0; v < 256 && peel_ok; v++) {          /* every level on every rung survives values -> peel */
            uint8_t t[HDGL_LADDER_TICK], back[HDGL_LADDER_TICK];
            for (int k = 0; k < HDGL_LADDER_TICK; k++) t[k] = (uint8_t)(v + 37 * k);
            double A[HDGL_LADDER_RUNGS], D[HDGL_LADDER_RUNGS];
            hdgl_ladder_values(t, A, D);
            hdgl_ladder_peel(A, D, back);
            peel_ok = memcmp(t, back, sizeof t) == 0;
        }
        CHECK("ladder tick -> 14 analog values -> peeled back exactly", peel_ok);

        hdgl_library_t *ltx = malloc(sizeof *ltx), *lrx = malloc(sizeof *lrx);
        hdgl_library_init(ltx); hdgl_library_init(lrx);
        hdgl_step_dec_t *dec = calloc(1, sizeof *dec);
        hdgl_wire_t wt, wr;
        hdgl_wire_init(&wt, "k", 1, 3); hdgl_wire_init(&wr, "k", 1, 3);
        size_t N = 300000;
        uint8_t *src = malloc(N), *dst = malloc(N + 8 * HDGL_STEP_BLOCK), *coded = malloc(N * 2);
        const char *line = "0.0.0.0 ads.tracker.example.com\n";
        for (size_t i = 0; i < N; i++)
            src[i] = i < N / 3 ? (uint8_t)line[i % 32] : i < 2 * N / 3 ? (uint8_t)(rand() & 0xFF) : 0;
        size_t clen = 0;
        for (size_t off = 0; off < N; ) {
            size_t take = (off * 13 + 777) % 9000 + 1; if (take > N - off) take = N - off;
            clen += hdgl_step_encode(ltx, src + off, take, coded + clen, N * 2 - clen);
            off += take;
        }
        size_t got = 0; int ok = 1;
        for (size_t off = 0; off < clen && ok; ) {
            uint8_t f[HDGL_WIRE_FRAME], p[HDGL_WIRE_PAYLOAD];
            off += hdgl_wire_seal(&wt, coded + off, clen - off, f);
            int len = hdgl_wire_open(&wr, f, p);
            long k = len < 0 ? -1 : hdgl_step_decode(lrx, dec, p, (size_t)len, dst + got, N + 8 * HDGL_STEP_BLOCK - got);
            if (k < 0) ok = 0; else got += (size_t)k;
        }
        CHECK("300 KB (text, noise, zeros) through STEP + ladder + wire arrives byte for byte", ok && got == N && memcmp(src, dst, N) == 0);
        printf("  info: %zu stream bytes -> %zu coded (%.1f%%)\n", N, clen, 100.0 * clen / N);
        CHECK("text and zeros thirds cost little next to the noise third", clen < N * 0.55);
        uint8_t bad[16] = { 15, 9, 0x10, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        hdgl_library_t *l3 = malloc(sizeof *l3); hdgl_library_init(l3);
        hdgl_step_dec_t *d3 = calloc(1, sizeof *d3);
        CHECK("a malformed record is refused", hdgl_step_decode(l3, d3, bad, sizeof bad, dst, N) < 0);
        free(l3); free(d3); free(src); free(dst); free(coded); free(ltx); free(lrx); free(dec);
    }

    printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
