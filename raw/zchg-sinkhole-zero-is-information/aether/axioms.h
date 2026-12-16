/* axioms.h - the Tri-Emergent axioms (tri-emergent/AXIOMS.md) as one small exact-integer module.
 *
 * An element of Z[i, phi] is four integers: X = a + b*phi + c*i + d*i*phi, with phi*phi = phi + 1 and i*i = -1.
 * Nothing here uses floating point and nothing here uses another algebra's rules: every operation is
 * add, subtract, multiply on the four integers. The state carries an `inf` flag for the infinite state,
 * because inversion swaps 0 and infinity (A11) and reciprocation is total (A5).
 *
 * Reading of the collapse operator kappa (A9'): ONE class, three faces. Awaiting Josef's confirmation;
 * the choice is isolated in zi_class / zi_face below.
 */
#ifndef ZCHG_AXIOMS_H
#define ZCHG_AXIOMS_H
#include <stdint.h>

typedef struct { int64_t a, b, c, d; int inf; } zi_t;     /* a + b*phi + c*i + d*i*phi ; inf=1 is the infinite state */

zi_t zi_make(int64_t a, int64_t b, int64_t c, int64_t d);
zi_t zi_zero(void);                       /* the forced origin X := 0   (A0) */
zi_t zi_inf(void);                        /* the infinite state          (A11/A12) */
int  zi_eq(zi_t x, zi_t y);               /* exact equality of states */
zi_t zi_add(zi_t x, zi_t y);
zi_t zi_sub(zi_t x, zi_t y);
zi_t zi_mul(zi_t x, zi_t y);              /* A15/A16 product, exact */

/* A7, A14: the four operators */
zi_t zi_fire(zi_t x);                     /* X -> X + 2 */
zi_t zi_water(zi_t x);                    /* X -> X - 1 */
zi_t zi_earth(zi_t x);                    /* X -> X     */
zi_t zi_air2(zi_t x);                     /* X -> X + 1/2, held in half-units: returns 2X + 1 (the half-lattice) */
zi_t zi_translate(zi_t x);                /* X -> X + 1 */
zi_t zi_gather(zi_t x);                   /* X -> X - 1 */

/* A5, A11: reciprocation is total. Returns 0 inside the lattice (exact), 1 when the state is infinite->0,
 * 2 when x = 0 -> infinity, 3 when x is not a unit: its reciprocal lies outside Z[i,phi] (recorded, not trapped). */
int  zi_inv(zi_t x, zi_t *out);
zi_t zi_T(zi_t x, int *status);           /* A4: T(X) = 1 + 1/X */

/* A17 norms */
void zi_norm_i(zi_t x, int64_t *a, int64_t *b);   /* N_i(A+iB) = A^2 + B^2, itself an element a+b*phi of Z[phi] */
int64_t zi_norm_phi(int64_t a, int64_t b);        /* N_phi(a+b*phi) = a^2 + ab - b^2 */
int64_t zi_norm_total(zi_t x);                     /* N_phi(N_i(x)): +1 or -1 exactly for the units */

/* A9, A9': the collapse operator */
int     zi_class(zi_t x);                 /* kappa: every state is in the one class (returns 0) */
int64_t zi_face(zi_t x);                  /* the integer offset a of the state: -1, 0, +1 are the three faces */

/* A19: the tower s -> s*s - 2, componentwise modulo q (q = 0 is the collapsed origin: total) */
zi_t zi_tower_step(zi_t s, uint64_t q);
zi_t zi_modq(zi_t x, uint64_t q);
#endif
