/* spiral8_test.c - the spiral's own geometry, then the link over a bad channel. */
#include "spiral8.h"
#include "aether.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { int _c = (c); printf("  %s ", _c ? "PASS" : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) ok = 0; } while (0)
static uint64_t xs(uint64_t *r) { uint64_t x = *r; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *r = x; }
int main(int argc, char **argv) {
    double loss = argc > 1 ? atof(argv[1]) : 0.05, dup = argc > 2 ? atof(argv[2]) : 0.05;
    double phi = ae_phi(), G = ae_golden_angle(), pi2 = 8 * atan(1.0);
    printf("the spiral\n");
    CHECK(fabs(G - pi2 / (phi * phi)) < 1e-12, "G = 2 pi (2 - phi) = 2 pi / phi^2 = %.6f rad (%.3f deg)", G, G * 360 / pi2);
    CHECK(fabs((2 - phi) - 1 / (phi * phi)) < 1e-14, "phi^-2 = 2 - phi, no division");
    double S[8][2], mir = 0; for (int k = 0; k < 8; k++) { double a = k * G; S[k][0] = cos(a); S[k][1] = cos(-a); mir += fabs(S[k][0] - S[k][1]); }
    CHECK(mir < 1e-12, "S+ and S- share x for every k: mirror strands (k = 0..7)");
    double p = 1; for (int k = 0; k < 7; k++) p /= phi;
    CHECK(fabs(p * pow(phi, 7) - 1) < 1e-12, "echo: seven contractions p/phi give phi^-7 = %.5f", p);
    double psi = 1; for (int k = 0; k < 8; k++) psi *= sqrt(phi);
    CHECK(fabs(psi - pow(phi, 4)) < 1e-9, "Psi amplitude: sqrt(phi)^8 = phi^4");
    int dist = 1; for (int j = 0; j < 8; j++) for (int k = j + 1; k < 8; k++) { double d = fmod(fabs((k - j) * G), pi2); if (d > pi2 / 2) d = pi2 - d; if (d < 0.35) dist = 0; }
    CHECK(dist, "the eight twists a_k are at least 0.35 rad apart on the circle (golden spacing)");
    printf("\nthe link: %d octaves x %d steps x 2 strands = %d symbols of 9 bits (angle 128 x radius 4)\n", S8_OCT, S8_STEPS, S8_OCT * S8_STEPS * 2);
    s8_link_t tx, rx; s8_link_init(&tx, "spiral8-secret", 14, 5); s8_link_init(&rx, "spiral8-secret", 14, 5);
    uint64_t rng = 0x243F6A8885A308D3ULL;
    size_t total = 300000, sent = 0, got = 0, wire = 0; uint8_t *src = malloc(total);
    for (size_t i = 0; i < total; i++) src[i] = (uint8_t)xs(&rng);
    int frames = 0, dropped = 0, dupd = 0, bad = 0; size_t lostb = 0;
    static uint8_t fr[S8_FRAME_MAX], out[S8_PAY_MAX + 8];
    while (sent < total) {
        size_t n = total - sent < S8_PAY_MAX ? total - sent : S8_PAY_MAX;
        size_t fl = s8_send(&tx, src + sent, n, fr); frames++; wire += fl + 28;
        size_t at = sent; sent += n;
        if ((double)(xs(&rng) >> 11) / 9007199254740992.0 < loss) { dropped++; lostb += n; continue; }
        int rc = s8_recv(&rx, fr, fl, out);
        if (rc >= 0) { s8_ack(&tx); for (int i = 0; i < rc; i++) if (out[i] != src[at + i]) bad++; got += (size_t)rc; }
        if ((double)(xs(&rng) >> 11) / 9007199254740992.0 < dup) { dupd++; s8_recv(&rx, fr, fl, out); }
    }
    size_t fl = s8_send(&tx, src, node A, fr); fr[S8_HDR + 9] ^= 1;
    int tam = s8_recv(&rx, fr, fl, out) == -1;
    printf("  %d frames, %zu bytes sent, channel lost %d and repeated %d\n", frames, total, dropped, dupd);
    printf("  delivered %zu bytes, %d wrong; swept %llu lost frames, took %llu repeats\n", got, bad, (unsigned long long)rx.swept, (unsigned long long)rx.repeats);
    printf("  wire %zu bytes for %zu delivered = %.2fx the data (UDP/IP included)\n", wire, got, (double)wire / got);
    CHECK(bad == 0 && got + lostb == total, "every delivered byte exact; delivered + lost = sent");
    CHECK(tam, "one flipped sample is refused");
    printf("%s\n", ok ? "ALL PASS" : "FAILED");
    return !ok;
}
