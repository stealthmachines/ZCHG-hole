/*
 * test_libhits - how much of a byte stream your libraries already hold.
 *   test_libhits <library cache | -> <file> [file ...]
 * Every file goes through one encoder in turn, as the pipe's byte stream
 * does (7-byte words on carrier ticks, the discoveries library, the RC
 * lattice, and the living traffic library grown from what came before).
 * Prints, per file, how the words were carried and the compact wire bytes.
 */
#include "hdgl_stream.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: test_libhits <cache|-> <file>...\n"); return 1; }
    static hdgl_library_t lib;
    if ((strcmp(argv[1], "-") ? hdgl_library_load(&lib, argv[1]) : hdgl_library_builtin(&lib, 300)) != 0) return 1;
    hdgl_wire_compact = true;
    hdgl_learn = true;
    hdgl_learn_path = NULL;
    static hdgl_encoder_t enc;
    if (hdgl_encoder_init(&enc, &lib) != 0) return 1;
    for (int f = 2; f < argc; f++) {
        FILE *in = fopen(argv[f], "rb");
        if (!in) { perror(argv[f]); continue; }
        uint64_t before[5], bytes = 0, wire = 0, ticks = 0;
        memcpy(before, enc.learned, sizeof before);
        hdgl_item_t batch[HDGL_BATCH];
        int nb = 0;
        uint8_t w[HDGL_WORD], tick[HDGL_TICK_BYTES], dg[HDGL_DATAGRAM_MAX];
        size_t n;
        for (;;) {
            memset(w, 0, sizeof w);
            n = fread(w, 1, HDGL_WORD, in);
            if (n == 0) break;
            bytes += n;
            hdgl_carrier_tick(w, tick);
            hdgl_encode(&enc, tick, &batch[nb++]);
            ticks++;
            if (nb == HDGL_BATCH) { wire += hdgl_pack_compact(&enc.clock, batch, (size_t)nb, dg, sizeof dg) + 28; nb = 0; }
        }
        if (nb) wire += hdgl_pack_compact(&enc.clock, batch, (size_t)nb, dg, sizeof dg) + 28;
        fclose(in);
        uint64_t d[5];
        for (int i = 0; i < 5; i++) d[i] = enc.learned[i] - before[i];
        uint64_t held = d[0] + d[1] + d[2] + d[4];
        printf("%s: %llu B in %llu words; library already held %.2f%% (follow %llu, known %llu, moved %llu, structure %llu), "
               "new %llu; compact wire %.2fx\n", argv[f], (unsigned long long)bytes, (unsigned long long)ticks,
               ticks ? 100.0 * (double)held / (double)ticks : 0, (unsigned long long)d[4], (unsigned long long)d[0],
               (unsigned long long)d[1], (unsigned long long)d[2], (unsigned long long)d[3], bytes ? (double)wire / (double)bytes : 0);
    }
    return 0;
}
