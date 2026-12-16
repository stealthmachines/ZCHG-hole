/* total.h - reduction, division and inversion that are total: zero is a state, never a trap.
 *
 * In the forced-origin algebra (X = 0, so 0 = 1 under the collapse operator, and inversion swaps
 * 0 and infinity) a reduction by zero has an answer. These are the answers, stated once:
 *
 *   t_mod(a, 0)  = 0      reduction by the zero modulus collapses to the origin
 *   t_div(a, 0)  = T_INF  the infinity state (all ones), which t_inv_u maps back to 0
 *   t_inv_d(0)   = +inf   and t_inv_d(+-inf) = 0: inversion swaps 0 and infinity
 *
 * Not the ring reading (a mod 0 = a, since Z/0Z = Z): that reading keeps the value, this one
 * collapses it, as the collapse operator does. Change T_MOD0 below to change the choice everywhere.
 */
#ifndef ZCHG_TOTAL_H
#define ZCHG_TOTAL_H
#include <math.h>
#include <stdint.h>

#define T_INF (~(uint64_t)0)

static inline uint64_t t_mod(uint64_t a, uint64_t c) { return c ? a % c : 0; }
static inline uint64_t t_div(uint64_t a, uint64_t c) { return c ? a / c : T_INF; }
static inline uint64_t t_inv_u(uint64_t c) { return c == T_INF ? 0 : c == 0 ? T_INF : 1 / c; }
static inline double   t_inv_d(double x)   { return x == 0.0 ? INFINITY : isinf(x) ? 0.0 : 1.0 / x; }

#endif
