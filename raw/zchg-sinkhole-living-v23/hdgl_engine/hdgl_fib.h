/*
 * hdgl_fib.h - forum post 1271 #4: the Fibonacci ring and its RECURSE
 * topology, with the three fixes the post lists (grown arenas, an edge hash
 * for midpoints, the frontier - the last 9 vertices - in the 256-byte block).
 *
 * Ring: omega = (1 + sqrt 5) / 2, g = 2 pi (2 - omega); (a, b) = (0, 1),
 * advance (a, b) -> (b, a + b). Resolve: p = a omega + (b - a), e = 1 / p,
 * k = round(ln p / ln omega) (0 at (0, 1)), angle = k g, v_dim = k + 1,
 * s_plus = (cos angle, sin angle, k). Parity = b (b - a) - a^2 (Cassini).
 * Up to B = 5: the complete simplex of min(v_dim, 8) vertices at radius p,
 * phase angle + 2 pi i / n, z = i e. Past it, every edge (u, v) gets
 * w = rotate_z(alpha u + beta v, angle), alpha = e a omega, beta = e (b - a);
 * every face gets 3 inscribed edges and 3 corner faces, and then
 *   parity +1: an apex c = e (a omega w_uv + (b - a) w_vz) + s_plus,
 *              3 edges and 3 faces to it;
 *   parity -1: the central face (w_uv, w_vz, w_zu).
 * Block (256 B): u32 V @0, u32 E @4, u32 F @8, i64 parity @16, i64 Euler @24,
 * then up to 9 vertices (x, y, z doubles) from @32: the last 9.
 */
#ifndef HDGL_FIB_H
#define HDGL_FIB_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } hdgl_vec_t;

typedef struct {
    int64_t a, b;
    hdgl_vec_t *v; uint32_t (*e)[2]; uint32_t (*f)[3];
    size_t nv, ne, nf, cv, ce, cf;
    int64_t parity, k;
} hdgl_fib_t;

void   hdgl_fib_init(hdgl_fib_t *t);               /* (a, b) = (0, 1), its topology */
void   hdgl_fib_free(hdgl_fib_t *t);
int    hdgl_fib_step(hdgl_fib_t *t);                /* advance the ring, grow; -1 out of memory */
void   hdgl_fib_block(const hdgl_fib_t *t, uint8_t out[256]);

#endif
