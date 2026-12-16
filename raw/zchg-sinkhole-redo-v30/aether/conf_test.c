/* conf_test.c - what a listener WITHOUT the key reads of the pipe's coded frames. Libc and libm only.
 * 200 KiB of JSON log lines are coded the way the pipe does it (genome, dense z8 frames on the public ring), then each frame body is encrypted (pa_xor). Four listeners:
 *   right key | key differing in one bit | no key at all, reading the frames as sent (an eavesdropper) | and, as a CONTROL, the same frames with the encryption switched off.
 * "symbols correct" is the share of symbols the listener emits that equal the true ones; chance is 1/512. */
#include "z8.h"
#include "dna.h"
#include "pipe_auth.h"
#include <math.h>
#include <stdlib.h>
#define SYMSPEC 1378
int main(void) {
    enum { SZ = 200000, MAXF = 400 }; uint8_t *d = malloc(SZ + 64); size_t t = 0; uint64_t r = 99;
    while (t < SZ) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; int n = snprintf((char *)d + t, 160, "{\"client\": \"192.168.0.%llu\", \"qname\": \"host%llu.example.com\", \"status\": \"OK\"}\n", (unsigned long long)(1 + r % 254), (unsigned long long)((r >> 8) % 5000)); t += (size_t)n; }
    uint8_t k[KEYB], kw[KEYB], pub[KEYB], ns[8] = {1,2,3,4,5,6,7,8}, nr[8] = {8,7,6,5,4,3,2,1}; for (int i = 0; i < KEYB; i++) k[i] = (uint8_t)(i * 37 + 5); memcpy(kw, k, KEYB); kw[9] ^= 0x10; pa_public(ns, nr, pub);
    dna_t S; dna_init(&S, 1); dna_commit(&S); z8_t tx, rx; z8_init(&tx, pub, KEYB); z8_init(&rx, pub, KEYB);
    static uint16_t sym[SYMSPEC + 64], sy2[SYMSPEC + 64]; static uint8_t b[1500], c[1500], bad[SYMSPEC + 64]; size_t at = 0; int frames = 0; long syms = 0, okc[4] = {0}, dec[4] = {0}, accepted[4] = {0}, hist[256] = {0}, cbytes = 0;
    while (at < SZ && frames < MAXF) {
        size_t used = 0; int m = dna_encode(&S, d + at, SZ - at < 20000 ? SZ - at : 20000, sym, 643, &used); if (m > 643) { dna_rollback(&S); break; }
        z8_t before = rx; size_t fl = z8d_tx(&tx, sym, m, b); dna_commit(&S); at += used; frames++; syms += m;
        uint8_t nonce[8]; uint32_t ws = (1u << 24) | (uint32_t)frames, st = 0; memcpy(nonce, &ws, 4); memcpy(nonce + 4, &st, 4);
        memcpy(c, b, fl); pa_xor(k, KEYB, nonce, c + 2, fl - 2);                                  /* what goes on the wire */
        for (size_t i = 2; i < fl; i++) { hist[c[i]]++; cbytes++; }
        for (int w = 0; w < 4; w++) {
            uint8_t p[1500]; memcpy(p, c, fl);
            if (w == 0) pa_xor(k, KEYB, nonce, p + 2, fl - 2); else if (w == 1) pa_xor(kw, KEYB, nonce, p + 2, fl - 2); else if (w == 3) memcpy(p, b, fl);   /* 2: as sent; 3: control, no encryption */
            z8_t cp = before; int64_t gap; int mm = z8d_rx(&cp, p, fl, sy2, bad, &gap); int clean = mm > 0 && gap == 0; for (int i = 0; i < mm; i++) if (bad[i]) clean = 0;
            accepted[w] += clean; dec[w] += mm > 0 ? mm : 0; for (int i = 0; i < mm && i < m; i++) okc[w] += sy2[i] == sym[i]; }
        z8_t adv = before; (void)adv; rx = before; for (size_t q = 0; q < (fl - Z8_LOCK) / Z8_STEP; q++) ae4_fire(&rx.R);   /* the honest receiver's ring moves on by the frame's steps */
    }
    const char *nm[4] = { "right key", "key differing in 1 bit", "no key (frames as sent)", "CONTROL: no encryption" };
    printf("coded %d frames (%ld symbols) from %zu bytes of JSON\n", frames, syms, at);
    for (int w = 0; w < 4; w++) printf("  listener: %-26s frames read as well-formed %3ld of %d; symbols emitted %6ld, correct %5.1f%% (chance 0.2%%)\n", nm[w], accepted[w], frames, dec[w], 100.0 * okc[w] / (double)(dec[w] ? dec[w] : 1));
    double e = (double)cbytes / 256, chi = 0; for (int i = 0; i < 256; i++) chi += ((double)hist[i] - e) * ((double)hist[i] - e) / e;
    printf("  ciphertext bytes on the wire: chi-square over 256 values = %.0f (255 expected for uniform, spread about 22), %ld bytes\n", chi, cbytes);
    int pass = accepted[0] == frames && okc[0] == syms && accepted[1] == 0 && accepted[2] == 0 && okc[1] < dec[1] / 50 + 1 && okc[2] < dec[2] / 50 + 1 && accepted[3] == frames && fabs(chi - 255) < 100;
    printf("%s\n  NOT shown: that frames leak nothing. Their length still shows how compressible the data is (zeros cost 74 bytes, random about 1.03x); the lock word is in the clear; the keystream has had no outside analysis.\n", pass ? "ALL PASS" : "FAILED");
    free(d); return pass ? 0 : 1;
}
