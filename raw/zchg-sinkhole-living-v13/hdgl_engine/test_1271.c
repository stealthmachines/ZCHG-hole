/*
 * test_1271 - forum post 1271 #2, #3, #4 as built, checked and measured.
 *   test_1271 [file ...]   each file is sent through #3 block by block
 */
#include "hdgl_atoms.h"
#include "hdgl_delta.h"
#include "hdgl_fib.h"
#include "hdgl_sha256.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char SECRET[] = "test cluster secret";

/* the #4 lattice: trace table, and each step's frontier block sent through #3,
 * the receiver growing its own lattice and checking what it rebuilt */
static void lattice(int kmax) {
    hdgl_atom_session_t s;
    hdgl_atom_session_init(&s, SECRET, sizeof SECRET - 1, 42);
    hdgl_fib_t tx, rx;
    hdgl_fib_init(&tx); hdgl_fib_init(&rx);
    hdgl_dict_t dtx, drx;
    hdgl_dict_init(&dtx, 1 << 20); hdgl_dict_init(&drx, 1 << 20);
    printf("(A,B)        K  Cassini        V          E          F  Euler  wire B  verify\n");
    for (int step = 0; step <= kmax; step++) {
        if (step) { assert(hdgl_fib_step(&tx) == 0); assert(hdgl_fib_step(&rx) == 0); }
        uint8_t blk[256], frame[HDGL_DELTA_MAX], back[256], mine[256];
        hdgl_fib_block(&tx, blk);
        size_t len = hdgl_delta_encode(&s, &dtx, (uint64_t)step, blk, frame, sizeof frame);
        int ok = hdgl_delta_decode(&s, &drx, (uint64_t)step, frame, len, back) == 0;
        hdgl_fib_block(&rx, mine);
        ok = ok && !memcmp(back, mine, 256);
        hdgl_dict_append(&dtx, blk, 256); hdgl_dict_append(&drx, back, 256);
        printf("(%lld,%lld)%*s %2lld  %+lld %10zu %10zu %10zu  %+5lld  %6zu  %s\n", (long long)tx.a, (long long)tx.b,
               (int)(9 - snprintf(NULL, 0, "(%lld,%lld)", (long long)tx.a, (long long)tx.b)), "", (long long)tx.k,
               (long long)tx.parity, tx.nv, tx.ne, tx.nf, (long long)tx.nv - (long long)tx.ne + (long long)tx.nf, len,
               ok ? "OK" : "FAIL");
        assert(ok);
    }
    hdgl_fib_free(&tx); hdgl_fib_free(&rx); hdgl_dict_free(&dtx); hdgl_dict_free(&drx);
}

/* the shared dictionary of #3: the #4 lattice's vertices (never sent), then the traffic */
static void seed(hdgl_dict_t *d, int kmax) {
    hdgl_fib_t t;
    hdgl_fib_init(&t);
    for (int i = 0; i < kmax; i++) hdgl_fib_step(&t);
    hdgl_dict_append(d, (const uint8_t *)t.v, t.nv * sizeof *t.v);
    hdgl_fib_free(&t);
}

static void send_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return; }
    hdgl_atom_lib_t lib;
    hdgl_atom_lib_init(&lib);
    hdgl_atom_session_t s;
    hdgl_atom_session_init(&s, SECRET, sizeof SECRET - 1, 7);
    hdgl_dict_t dtx, drx;
    hdgl_dict_init(&dtx, 1 << 20); hdgl_dict_init(&drx, 1 << 20);
    seed(&dtx, 10); seed(&drx, 10);
    uint8_t blk[256], frame[HDGL_DELTA_MAX], back[256];
    size_t in = 0, wire = 0, n = 0, got, kinds[3] = { 0 }, atoms[HDGL_ATOM_N] = { 0 };
    while ((got = fread(blk, 1, 256, f)) > 0) {
        if (got < 256) memset(blk + got, 0, 256 - got);
        atoms[hdgl_atom_for_symbol(&s, &lib, n)]++;
        size_t len = hdgl_delta_encode(&s, &dtx, n, blk, frame, sizeof frame);
        assert(hdgl_delta_decode(&s, &drx, n, frame, len, back) == 0 && !memcmp(back, blk, 256));
        kinds[frame[0]]++;
        hdgl_dict_append(&dtx, blk, 256); hdgl_dict_append(&drx, back, 256);
        in += got; wire += len; n++;
    }
    fclose(f);
    size_t used = 0;
    for (int i = 0; i < HDGL_ATOM_N; i++) used += atoms[i] > 0;
    printf("%s: %zu B in %zu blocks -> %zu B of #3 frames (%.3fx); EXACT %zu, SPARSE %zu, RAW %zu; "
           "all rebuilt exactly; %zu of 85 atoms carried them\n",
           path, in, n, wire, in ? (double)wire / (double)in : 0, kinds[0], kinds[1], kinds[2], used);
    hdgl_dict_free(&dtx); hdgl_dict_free(&drx);
}

int main(int argc, char **argv) {
    /* SHA-256 and HMAC known answers (FIPS 180-4, RFC 4231 case 2) */
    uint8_t h[32];
    hdgl_sha256("abc", 3, h);
    assert(h[0] == 0xba && h[1] == 0x78 && h[31] == 0xad);
    hdgl_hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, h);
    assert(h[0] == 0x5b && h[1] == 0xdc && h[31] == 0x43);
    hdgl_atom_lib_t lib;
    hdgl_atom_lib_init(&lib);
    assert(lib.count == 85);
    printf("PASS: SHA-256 and HMAC known answers; 85 atoms (#2)\n");
    lattice(10);
    for (int i = 1; i < argc; i++) send_file(argv[i]);
    return 0;
}
