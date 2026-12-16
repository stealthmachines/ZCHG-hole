#define _POSIX_C_SOURCE 199309L
/* bench.c - hot-path rate: pack, unpack and ORACLE-gate 16-tick datagrams
 * of a given mix, entirely in C, no sockets. */
#include "hdgl_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

int main(int argc, char **argv) {
    run_hdgl_self_verification();
    long rounds = argc > 1 ? atol(argv[1]) : 2000000;
    static const int pct_lib[] = {0, 50, 90, 100};
    hdgl_xi_t pts[16], out_pts[16];
    uint8_t modes[16], out_modes[16], dg[16 * 72];
    hdgl_ladder_tick_t ticks[16], out_ticks[16];
    uint32_t refs[16], out_refs[16];
    for (int i = 0; i < 16; i++) {
        hdgl_orbit_point((size_t)(i * 11) % hdgl_orbit_count(), &pts[i]);
        pts[i].s = 3; refs[i] = (uint32_t)i;
        for (int r = 0; r < 7; r++) { ticks[i].amp[r] = 1.0f / (float)(r + 1); ticks[i].delay[r] = (float)r; }
    }
    printf("%-12s %14s %12s %10s\n", "library %", "ticks/s", "MB/s wire", "B/tick");
    for (size_t m = 0; m < sizeof pct_lib / sizeof pct_lib[0]; m++) {
        for (int i = 0; i < 16; i++) modes[i] = (uint8_t)((i * 100 / 16) < pct_lib[m] ? HDGL_MODE_LIBHIT : HDGL_MODE_FULL7);
        double t0 = now(); size_t bytes = 0; long ok = 0;
        for (long r = 0; r < rounds; r++) {
            pts[r & 15].s = hdgl_trace_next(pts[r & 15].s);
            size_t n = hdgl_pack_batch_ex(dg, sizeof dg, pts, modes, ticks, refs, 16);
            long got = hdgl_unpack_batch(dg, n, out_pts, out_modes, out_ticks, out_refs, 16);
            ok += got == 16; bytes += n;
        }
        double dt = now() - t0;
        printf("%-12d %14.0f %12.1f %10.1f%s\n", pct_lib[m], 16.0 * rounds / dt, bytes / dt / 1e6,
               (double)bytes / (16.0 * rounds), ok == rounds ? "" : "  (gate refused some!)");
    }
    return 0;
}
