/* hdgl_carrier.c - see hdgl_carrier.h */
#include "hdgl_carrier.h"
#include <math.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

bool hdgl_carrier = false;

static const double DEPTH = 0.4, RANGE = 0.25;

static struct { int ready; double aref[7], dnom[7]; float level[14][16]; } C;

static void setup(void) {
    if (C.ready) return;
    const double phi = hdgl_phi_emergent(), r = pow(phi, -1.0 / phi), gt = 1.0 / (phi * phi);
    for (int k = 0; k < 7; k++) {
        C.aref[k] = pow(sqrt(phi) * pow(r, phi), k);
        C.dnom[k] = k == 0 ? 0.25 : fmod(k * gt, 1.0);
    }
    for (int s = 0; s < 14; s++)
        for (unsigned n = 0; n < 16; n++) {
            double x = (n + 0.5) / 16.0;
            if (s < 7) {
                C.level[s][n] = (float)(C.aref[s] * (1.0 + 2.0 * DEPTH * (x - 0.5)));
            } else {
                double d = fmod(C.dnom[s - 7] + 2.0 * RANGE * (x - 0.5) + 1.0, 1.0);
                C.level[s][n] = (float)(2.0 * M_PI * d);       /* radians, like a structure tick */
            }
        }
    C.ready = 1;
}

float hdgl_carrier_value(int slot, unsigned nibble) { setup(); return C.level[slot][nibble & 15]; }

void hdgl_carrier_tick(const uint8_t word[HDGL_WORD], uint8_t tick[HDGL_TICK_BYTES]) {
    setup();
    float v[14];
    for (int s = 0; s < 14; s++) v[s] = C.level[s][hdgl_nibble(word, s)];
    memcpy(tick, v, sizeof v);
}

bool hdgl_carrier_read(const uint8_t tick[HDGL_TICK_BYTES], uint8_t word[HDGL_WORD]) {
    setup();
    float v[14];
    memcpy(v, tick, sizeof v);
    memset(word, 0, HDGL_WORD);
    bool ok = true;
    for (int s = 0; s < 14; s++) {
        double x;
        if (s < 7) {
            x = 0.5 + ((double)v[s] / C.aref[s] - 1.0) / (2.0 * DEPTH);
        } else {
            double d = (double)v[s] / (2.0 * M_PI) - C.dnom[s - 7];
            d = fmod(d + 0.5, 1.0); if (d < 0) d += 1.0;              /* wrap to (-1/2, 1/2] turn */
            x = 0.5 + (d - 0.5) / (2.0 * RANGE);
        }
        if (!(x > -0.5 / 16 && x < 1.0 + 0.5 / 16)) ok = false;    /* NaN or off the ladder */
        int n = (int)floor(x * 16.0);
        if (n < 0) n = 0;
        if (n > 15) n = 15;
        word[s >> 1] |= (uint8_t)(n << ((s & 1) * 4));
    }
    return ok;
}
