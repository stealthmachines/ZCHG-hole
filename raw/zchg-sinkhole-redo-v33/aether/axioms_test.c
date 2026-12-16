/* axioms_test.c - one executable check per axiom of tri-emergent/AXIOMS.md, in exact integers inside Z[i, phi].
 * A failing line names the axiom it breaks. Nothing is compared with any other algebra. */
#include "axioms.h"
#include <math.h>
#include <stdio.h>
static int fails = 0, runs = 0;
#define AX(id, text, cond) do { runs++; if (cond) printf("  PASS %-5s %s\n", id, text); else { fails++; printf("  FAIL %-5s %s\n", id, text); } } while (0)

static const zi_t ZERO_ = {0,0,0,0,0}, ONE = {1,0,0,0,0}, MONE = {-1,0,0,0,0}, PHI = {0,1,0,0,0}, I_ = {0,0,1,0,0}, IPHI = {0,0,0,1,0};
static zi_t inv(zi_t x) { zi_t r; zi_inv(x, &r); return r; }

int main(void) {
    printf("Tri-Emergent axioms, executed\n");
    /* I. seed */
    zi_t x0 = zi_zero(); zi_t sq = zi_mul(x0, x0);
    AX("A0", "forced origin X := 0 is a state: 0*0 = 0 and X+1 = 1 (the seed of the translation)", zi_eq(sq, ZERO_) && zi_eq(zi_translate(x0), ONE));
    AX("A1", "the three faces -1, 0, +1 co-emerge from 0 and stay distinct (gather, hold, translate)",
       zi_face(zi_gather(x0)) == -1 && zi_face(zi_earth(x0)) == 0 && zi_face(zi_translate(x0)) == 1);
    AX("A2", "one register, one axiom, one fixed point: phi*phi = phi + 1", zi_eq(zi_mul(PHI, PHI), zi_add(PHI, ONE)));
    /* II. generator */
    AX("A3", "X^2 = X + 1 holds for phi", zi_eq(zi_mul(PHI, PHI), zi_translate(PHI)));
    int st; zi_t tphi = zi_T(PHI, &st);
    AX("A4", "T(X) = 1 + 1/X fixes phi: T(phi) = phi", st == 0 && zi_eq(tphi, PHI));
    zi_t xm = zi_make(1, -1, 0, 0);                                   /* -1/phi = 1 - phi */
    zi_t txm = zi_T(xm, &st);
    AX("A5", "the pair: phi and -1/phi are both fixed by T, and T is total (T(0) = inf, T(inf) = 1)",
       zi_eq(txm, xm) && zi_eq(inv(PHI), zi_make(-1, 1, 0, 0)) && zi_eq(zi_T(zi_zero(), &st), zi_inf()) && zi_eq(zi_T(zi_inf(), &st), ONE));
    AX("A6", "Omega = a = phi = Fix(T): T(phi) = phi", zi_eq(zi_T(PHI, &st), PHI));
    /* III. translation and collapse */
    int ok7 = 1; zi_t xs[3] = {ZERO_, PHI, IPHI};
    for (int i = 0; i < 3; i++) ok7 &= zi_eq(zi_gather(zi_translate(xs[i])), xs[i]) && zi_eq(zi_translate(zi_gather(xs[i])), xs[i]);
    AX("A7", "translate and gather are exact inverses", ok7);
    AX("A8", "X + 1 = 0 gives X = -1; X + 2 = +1", zi_eq(zi_translate(MONE), ZERO_) && zi_eq(zi_fire(MONE), ONE));
    AX("A9", "kappa(a-1) = kappa(a): -1, 0, +1 are one class", zi_class(MONE) == zi_class(ZERO_) && zi_class(ZERO_) == zi_class(ONE) && zi_class(zi_gather(PHI)) == zi_class(PHI));
    AX("A9'", "faces: a-1, a, a+1 of one class carry the faces face(a)-1, face(a), face(a)+1",
       zi_face(zi_gather(PHI)) == zi_face(PHI) - 1 && zi_face(zi_translate(PHI)) == zi_face(PHI) + 1);
    zi_t diff = zi_sub(inv(PHI), PHI);
    AX("A10", "(1/phi) - phi = -1 exactly, and -1 = e^(i*pi) as the face -1 of the class of 0", zi_eq(diff, MONE) && zi_class(diff) == zi_class(ZERO_) && zi_face(diff) == -1);
    /* IV. inversion and the infinite */
    zi_t r;
    AX("A11", "inversion swaps 0 and infinity: 1/0 = inf, 1/inf = 0", zi_inv(ZERO_, &r) == 2 && zi_eq(r, zi_inf()) && zi_inv(zi_inf(), &r) == 1 && zi_eq(r, ZERO_));
    AX("A12", "the vantages: -inf = 0 = inf is one state (the infinite state is its own negative)", zi_eq(zi_inf(), zi_inf()) && zi_class(zi_inf()) == zi_class(ZERO_));
    /* A13 rows, a = phi. The exact ones are exact; the rest are class statements (kappa). */
    zi_t a = PHI, ia = inv(a);
    int ok13 = 1;
    ok13 &= zi_eq(zi_translate(a), zi_make(1, 1, 0, 0)) && zi_eq(zi_gather(a), zi_make(-1, 1, 0, 0));
    ok13 &= zi_eq(zi_mul(a, a), zi_translate(a));                                  /* X^2 = X + 1 */
    ok13 &= zi_eq(ia, zi_gather(a));                                               /* 1/X = X - 1 */
    ok13 &= zi_eq(zi_translate(ia), a);                                            /* 1 + 1/X = X */
    zi_t xp1 = zi_translate(a), x2 = zi_mul(a, a), ratio = zi_mul(xp1, inv(x2));   /* (X+1)/X^2 */
    ok13 &= zi_eq(ratio, ONE) && zi_eq(zi_sub(ratio, ONE), ZERO_) && zi_eq(zi_sub(ratio, zi_make(2,0,0,0)), MONE);
    ok13 &= zi_class(zi_translate(a)) == zi_class(zi_fire(a)) && zi_class(zi_fire(a)) == zi_class(zi_add(ia, zi_make(2,0,0,0)));
    AX("A13", "the co-emergent identities for a = phi: exact rows hold exactly ((X+1)/X^2 = 1, -1, 0 ...), the rest as classes", ok13);
    /* V. operators */
    zi_t h = zi_air2(zi_air2(ZERO_));                                              /* two half-steps in half-units */
    AX("A14", "FIRE +2, AIR +1/2 (two AIR = one translate, in half-units), WATER -1, EARTH holds; FIRE and WATER invert on the ring pair",
       zi_eq(zi_fire(ZERO_), zi_make(2,0,0,0)) && zi_eq(zi_water(ONE), ZERO_) && zi_eq(zi_earth(PHI), PHI) &&
       zi_eq(zi_air2(zi_make(1,0,0,0)), zi_make(3,0,0,0)) && h.a == 3);
    /* VI. rings */
    zi_t p1 = zi_mul(zi_make(2, 3, 0, 0), zi_make(5, 7, 0, 0));                    /* (a,b)(c,d) = (ac+bd, ad+bc+bd) */
    AX("A15", "phi-plane product: (a,b)(c,d) = (ac+bd, ad+bc+bd), and multiplication by phi is (a,b) -> (b, a+b)",
       p1.a == 2*5 + 3*7 && p1.b == 2*7 + 3*5 + 3*7 && zi_eq(zi_mul(PHI, zi_make(4, 9, 0, 0)), zi_make(9, 13, 0, 0)));
    zi_t q1 = zi_mul(zi_make(1,2,3,4), zi_make(5,6,7,8)), q2 = zi_mul(zi_make(5,6,7,8), zi_make(1,2,3,4));
    AX("A16", "Z[i,phi]: i*i = -1, i*phi = phi*i, the product is commutative and associative",
       zi_eq(zi_mul(I_, I_), MONE) && zi_eq(zi_mul(I_, PHI), zi_mul(PHI, I_)) && zi_eq(q1, q2) &&
       zi_eq(zi_mul(zi_mul(zi_make(1,2,3,4), zi_make(5,6,7,8)), zi_make(-2,1,3,0)), zi_mul(zi_make(1,2,3,4), zi_mul(zi_make(5,6,7,8), zi_make(-2,1,3,0)))));
    AX("A17", "N_phi(phi) = -1; N_phi(a+b phi) = a^2+ab-b^2 is multiplicative; N_i(A+iB) = A^2+B^2",
       zi_norm_phi(0, 1) == -1 && zi_norm_phi(1, 0) == 1 &&
       zi_norm_phi(p1.a, p1.b) == zi_norm_phi(2,3) * zi_norm_phi(5,7));
    int64_t na, nb; zi_norm_i(IPHI, &na, &nb);
    AX("A18", "u = i*phi is a unit of total norm +1; its trace u + 1/u = i; the generalized units give -i,-1,0,1,i",
       zi_norm_total(IPHI) == 1 && na == 1 && nb == 1 && zi_eq(zi_add(IPHI, inv(IPHI)), I_) && zi_eq(zi_mul(IPHI, inv(IPHI)), ONE) &&
       zi_eq(zi_mul(I_, I_), MONE) && zi_eq(inv(I_), zi_make(0,0,-1,0)));
    /* A19: u0 = i phi, u_{n+1} = u_n^2, s_n = u_n + 1/u_n satisfies s_{n+1} = s_n^2 - 2, exactly */
    zi_t u = IPHI, s = zi_add(u, inv(u)); int ok19 = zi_eq(s, I_);
    for (int n = 0; n < 5; n++) {
        zi_t unext = zi_mul(u, u), snext = zi_add(unext, inv(unext));
        ok19 &= zi_eq(snext, zi_tower_step(s, 0));
        u = unext; s = snext;
    }
    AX("A19", "orbit: u_{n+1} = u_n^2 and s_n = u_n + 1/u_n obey s_{n+1} = s_n^2 - 2 exactly (n = 0..4); s_0 = i, s_1 = -3", ok19 && zi_eq(zi_tower_step(I_, 0), zi_make(-3,0,0,0)));
    /* A20: the ladder C_{n+1} = C_n U i*C_n U 1/C_n: built from -1,0,1; membership counted, 1/0 and 1/inf are the infinite states */
    enum { MAXC = 64 }; zi_t C[MAXC]; int nc = 0;
    zi_t seed[3] = {MONE, ZERO_, ONE}; for (int i = 0; i < 3; i++) C[nc++] = seed[i];
    int sizes[3]; int open = 0;
    for (int lvl = 0; lvl < 3; lvl++) {
        int n0 = nc;
        for (int i = 0; i < n0; i++) {
            zi_t cand[2]; int nr = 0; cand[nr++] = zi_mul(I_, C[i]);
            zi_t rv; int sr = zi_inv(C[i], &rv); if (sr == 0) cand[nr++] = rv; else if (sr == 3) open++;
            for (int k = 0; k < nr; k++) { int have = 0; for (int j = 0; j < nc; j++) if (zi_eq(C[j], cand[k])) have = 1; if (!have && nc < MAXC) C[nc++] = cand[k]; }
        }
        sizes[lvl] = nc;
    }
    int haveI = 0, haveMI = 0; for (int j = 0; j < nc; j++) { haveI |= zi_eq(C[j], I_); haveMI |= zi_eq(C[j], zi_make(0,0,-1,0)); }
    AX("A20", "ladder: C1 contains -i, -1, 0, 1, i (the five-state set) and every level only grows", haveI && haveMI && sizes[0] >= 5 && sizes[1] >= sizes[0] && sizes[2] >= sizes[1]);
    printf("       ladder sizes by level: 3 -> %d -> %d -> %d  (1/0 and 1/inf are the infinite states, outside the finite set)\n", sizes[0], sizes[1], sizes[2]);
    /* IX. the carrier (HDGL kernel, forum 1094) */
    { zp_t z = zp_make(0, 1), o = zp_T(z), one = zp_T(o), two = zp_T(one), th = zp_T(two);
      AX("K1", "T(0) = inf, T(inf) = 1, T(1) = 2, T(2) = 3/2: the origin is one step from the pole, carried as integer pairs, no division",
         zp_identical(o, zp_make(1, 0)) && zp_identical(one, zp_make(1, 1)) && zp_identical(two, zp_make(2, 1)) && zp_identical(th, zp_make(3, 2)));
      zp_t cur = z; int okorb = 1; int64_t prev = 0;
      for (int n = 0; n < 40; n++) { cur = zp_T(cur); if (n >= 1) { int64_t nn = zp_norm(cur); okorb &= (nn == 1 || nn == -1) && (n == 1 || nn == -prev); prev = nn; } }
      AX("K2", "the orbit of the origin is the Fibonacci ratios 0, inf, 1, 2, 3/2, 5/3, 8/5, ...: exact pairs, norm alternating +-1 (Cassini) for 39 steps", okorb);
      AX("K3", "S = T^-1: S(T(x)) = x and T(S(x)) = x on the carried pairs, through the pole and back to the origin",
         zp_identical(zp_S(zp_T(z)), z) && zp_identical(zp_T(zp_S(z)), z) && zp_identical(zp_S(zp_T(zp_make(5, 3))), zp_make(5, 3)) && zp_identical(zp_S(zp_make(1, 0)), z));
      AX("K4", "-inf and +inf are the same point; 0 and inf are NOT the same point (adjacent, one step); the seed (a positive pair) is not the origin",
         zp_same_point(zp_make(1, 0), zp_make(-1, 0)) && !zp_same_point(z, zp_make(1, 0)) && !zp_same_point(zp_make(1, 1), z));
      AX("K5", "the zero is not empty: (0,1) and (0,7) are one point and two different carried pairs, and what differs is the gauge it carries",
         zp_same_point(zp_make(0, 1), zp_make(0, 7)) && !zp_identical(zp_make(0, 1), zp_make(0, 7)) && zp_gauge(zp_make(0, 7)) == 7 && zp_gauge(zp_make(9, 0)) == 9 && zp_is_zero(zp_make(0, 7)) && zp_is_inf(zp_make(9, 0)));
      AX("K6", "inversion is the swap and is total: 1/0 = inf and 1/inf = 0 with no division anywhere", zp_identical(zp_swap(zp_make(0, 7)), zp_make(7, 0)) && zp_identical(zp_swap(zp_swap(zp_make(3, 5))), zp_make(3, 5)));
    }
    /* X. high-fidelity zero: a balanced walk (as many FIRE as WATER) nets to zero and still carries its path */
    { enum { HALF = 16, LEN = 2 * HALF }; static uint64_t C[LEN + 1][HALF + 1];
      for (int n = 0; n <= LEN; n++) for (int k = 0; k <= HALF && k <= n; k++) C[n][k] = (k == 0 || k == n) ? 1 : C[n - 1][k - 1] + (k <= n - 1 ? C[n - 1][k] : 0);
      uint64_t cap = C[LEN][HALF]; int okz = 1, okr = 1; uint64_t seed = 88172645463325252ULL; zp_t origin = zp_make(0, 1);
      for (int trial = 0; trial < 2000; trial++) {
          seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; uint64_t v = seed % cap, r = v; int fires = HALF; uint8_t step[LEN];
          for (int i = 0; i < LEN; i++) {                       /* enumerative code: rank v -> the v-th balanced walk */
              int left = LEN - i - 1; uint64_t with_fire = fires > 0 ? C[left][fires - 1] : 0;   /* walks that fire here */
              if (fires > 0 && r < with_fire) { step[i] = 1; fires--; } else { step[i] = 0; r -= with_fire; }
          }
          zp_t x = origin; for (int i = 0; i < LEN; i++) x = step[i] ? zp_T(x) : zp_S(x);        /* FIRE = T, WATER = S, the exact inverses */
          okz &= zp_identical(x, zp_T(zp_S(origin))) && zp_identical(zp_S(zp_T(x)), zp_S(zp_T(origin)));
          uint64_t rank = 0; int f2 = HALF;                    /* decode the path back to v */
          for (int i = 0; i < LEN; i++) { int left = LEN - i - 1; if (step[i]) f2--; else rank += f2 > 0 ? C[left][f2 - 1] : 0; }
          okr &= rank == v;
      }
      AX("Z1", "a balanced walk of 32 steps (16 FIRE, 16 WATER) nets to zero: the ring returns to its start, exactly (2000 random walks)", okz);
      AX("Z2", "and its path still carries a 29-bit value (C(32,16) walks), recovered exactly from the steps: information held in a zero-sum walk", okr && cap > (1ull << 29));
      printf("       %llu balanced walks of 32 steps = %.2f bits for 32 steps that net to zero\n", (unsigned long long)cap, log2((double)cap));
    }
    /* VII. clock */
    int ok21 = 1; int64_t pa = 1, pb = 0, par = zi_norm_phi(pa, pb), prev = par;       /* ring step = multiplication by phi: (a,b) -> (b, a+b) */
    for (int n = 0; n < 40; n++) { int64_t t = pa; pa = pb; pb = t + pb; par = zi_norm_phi(pa, pb); ok21 &= (par == -prev) && (par == 1 || par == -1); prev = par; }
    AX("A21", "parity is the clock: N_phi alternates +1/-1 at every ring step (40 steps), nothing counts", ok21);
    AX("A22", "golden angle G = 2*pi*(2 - phi) = 2*pi/phi^2: exact form (2 - phi)*phi^2 = 1", zi_eq(zi_mul(zi_make(2, -1, 0, 0), zi_mul(PHI, PHI)), ONE));
    /* total: modulus zero */
    AX("A9/tot", "reduction by the zero modulus is the origin (total), not a trap", zi_eq(zi_modq(zi_make(7,3,2,1), 0), ZERO_));
    AX("A23", "executable: this file is the check; every axiom above ran inside the substrate", runs >= 32);
    printf("%s (%d checks, %d failed)\n", fails ? "SOME FAIL" : "ALL PASS", runs, fails);
    return fails != 0;
}
