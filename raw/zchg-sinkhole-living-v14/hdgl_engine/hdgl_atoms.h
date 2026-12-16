/*
 * hdgl_atoms.h - forum post 1271 #2, as written.
 *
 * Library: 5 gates (none, Cantor 0.50 s depth 4, Cantor 0.25 s depth 5,
 * Thue-Morse 0.125 s, Thue-Morse 0.250 s) x 17 Weierstrass AMs (flat, and
 * a in {0.5, 0.7} x b in {phi, 2} x f0 in {1, 2, 3, 5}, 4 stages) = 85 atoms.
 * atom(u) = max(|gate(u) * am(u)|, 0.08), am(u) = 1 + 0.72 y / sum a^k,
 * y = sum_k a^k cos(2 pi f0 b^k u).
 * session_key = HKDF-SHA256(salt = nonce(8) || rotation(8), ikm = secret,
 *                           info = "hdgl-atom-select v1", 32 bytes)
 * atom_for_symbol(n) = first 8 bytes of HMAC-SHA256(key, n) mod 85.
 * The library is public; only the selection is secret.
 */
#ifndef HDGL_ATOMS_H
#define HDGL_ATOMS_H

#include <stddef.h>
#include <stdint.h>

#define HDGL_ATOM_N          85
#define HDGL_ROTATE_SECONDS  600

typedef struct { int kind; double period_s; int depth; } hdgl_gate_t;   /* 0 none, 1 Cantor, 2 Thue-Morse */
typedef struct { double a, b, f0; int stages; } hdgl_am_t;               /* stages 0: flat */
typedef struct { hdgl_gate_t gate; hdgl_am_t am; } hdgl_atom_t;
typedef struct { hdgl_atom_t atom[HDGL_ATOM_N]; size_t count; } hdgl_atom_lib_t;
typedef struct { uint8_t key[32]; uint64_t nonce, rotation; } hdgl_atom_session_t;

void   hdgl_atom_lib_init(hdgl_atom_lib_t *lib);
double hdgl_atom_eval(const hdgl_atom_lib_t *lib, size_t i, double u);
void   hdgl_atom_session_init(hdgl_atom_session_t *s, const void *secret, size_t len, uint64_t nonce);
void   hdgl_atom_session_rotate(hdgl_atom_session_t *s, const void *secret, size_t len);
size_t hdgl_atom_for_symbol(const hdgl_atom_session_t *s, const hdgl_atom_lib_t *lib, uint64_t n);

#endif
