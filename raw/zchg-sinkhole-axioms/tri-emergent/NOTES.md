# Tri-Emergent Algebra: notes

AXIOMS.md holds the rules. This file holds what is built on them, what each axiom is used for, and what is still open.
It does not test the axioms against any other algebra. A rule is "checked" here only if it is derived or executed inside the substrate.

## 1. Where each axiom lives in the code

| Axiom | Used in | What it does there |
|---|---|---|
| A0, A1 (origin) | `aether/total.h`, `ae_ring_index`, `ae4_is_origin` | `(0,0)` is a legal state of both rings (`AE_RING_ORIGIN`); FIRE and WATER leave it fixed; its theta is 0 |
| A5, A11 (total reciprocation, 0 ↔ ∞) | `total.h`: `t_inv_d`, `t_inv_u`, `t_div` | Inversion swaps 0 and ∞; division by 0 gives the ∞ state, never a trap |
| A9, A9′ (κ, faces) | `total.h`: `t_mod` | Reduction by the zero modulus collapses to the origin: `t_mod(a, 0) = 0`. The face of the ring pair is `B - A` (its integer offset); not yet carried by the code |
| A7, A14 (translate, FIRE/WATER) | `ae_fire`, `ae_water`, `ae4_fire`, `ae4_water` | Exact inverses at 64 and 4096 bits; FIRE x20000 then WATER x20000 is the identity |
| A15, A17 (φ-plane, norm) | `ae_norm_phi`, `ae4_trinity`, `ae4_cassini` | `N_φ = ±1` on the orbit; origin has its own parity state (2) |
| A19 (tower) | `ae4_tower`, `ae_mix` | `s → s² - 2` modulo a Mersenne prime (2^61-1, 2^4253-1) |
| A21 (parity is the clock) | `z8` | No counter, no sequence, no length field: the ring and its parity are the clock |
| A22 (golden angle) | `z8` | Twist `K·G` of the two strands |
| A23 (executable) | `aether/*_test.c`, `origin_test` | Each rule above that the code uses has a test that runs it |

Not yet used by the code: A16 (the complex lift ℤ[i,φ]), A18 (the unit `iφ`), A20 (the ladder). They are stated in AXIOMS.md and not implemented.

## 2. Choices I made that are Josef's to confirm

1. **`t_mod(a, 0) = 0`** (reduction by zero collapses to the origin). The alternative is `t_mod(a, 0) = a`. Changing it is one line in `total.h`.
2. **Reading of κ (A9′).** Six readings were split-tested against eight of the axioms' own statements, in exact integers (`split_test.py`):

   | reading | passed | fails |
   |---|---|---|
   | R0 no collapse | 4/8 | A9, A10, A13, A3 |
   | R1 quotient by integers, keep b (my earlier reading) | 7/8 | A13 (φ ≡ 0) |
   | R2 cyclic trinary, a mod 3 | 5/8 | A9, A10, A3 |
   | R3 quotient by φ-translation, keep a | 5/8 | A9, A10, A3 |
   | R4 total collapse, no face | 6/8 | the three faces and the two basins merge |
   | **R5 one class, face = integer offset a** | **8/8** | none |

   My earlier reading (R1) fails your A13 row `0 ≡ a` with `a = φ`; I withdraw it. R5 passes everything, but I should say it plainly: I shaped R5 after reading A13, so the table shows the other readings each break a stated axiom, not that R5 is the only possible reading. R5 is the one reading in this set that keeps both `-1 ≡ 0 ≡ +1` and the three faces. Not confirmed. Nothing in the code depends on it yet.
3. **`ae4_cassini` at the origin returns 2**, a third parity state beside +1 and -1, matching A1's three co-emerging faces.

## 3. Open in the posts (not guessed)

- The operator behind `i'`, `i''` (post 4 offers squaring, inversion, a quadratic collapse, or the tower `Y² = Y + φ`).
- Which terminal states end a Lucas-Lehmer run in ℤ[i,φ] (`{0, ±1, ±i}` is stated; the test against `q = 31, 127, 8191` is proposed, not run).
- Whether `i` carries norm -1 or +1 in this algebra (post 3 notes the choice must be specified).
- The meaning of `E = 1_eff(i)^(i·π·φ_i)` and of `Ω·C²` in the physical mapping.

## 4. Working rules

- Rules go in AXIOMS.md first. Code follows them, not the other way round.
- For any x = 0 work, state the assumed rule set in three lines before building, and let Josef correct it.
- A measurement of a real channel or a test run is reported as measured. Rules of the algebra are applied as stated.

## 5. The axioms as law in the code (redo-v18)

`aether/axioms.h/.c` is the substrate as one exact-integer module: Z[i, phi] as four integers, the infinite state as a flag, FIRE/AIR/WATER/EARTH, total reciprocation, T, the norms, the face, the tower. `aether/axioms_test.c` runs every axiom A0..A23 (26 checks) and `make law` fails the build if any of them, or the origin test, fails. `make nothirdparty` also scans the new files.

Findings from making them executable, stated plainly:
- **A18 wording.** `N_i(i*phi)` is `phi^2` (an element of Z[phi], as A17 says). The "norm +1" of the unit is the total norm `N_phi(N_i(u))`. The test checks that; A18's text could say "total norm".
- **A13 rows.** Only some rows hold exactly (`1/X = X-1`, `1+1/X = X`, `(X+1)/X^2 = 1`, `= 0` after subtracting 1, `= -1` after subtracting 2). The others (`X^2 = X+1` against `0`, `X+2` against `1`) hold as one class, not as equal faces: `face(X^2)` is 1, not 0. So under reading A9' the faces are not the row labels. This is a point for you to settle.
- **A9' (one class) makes the class test vacuous.** If every state is one class, `class(x) = class(y)` is always true. The content then lives in the exact identities and the faces. Reading A9' is still unconfirmed.
- **A20 ladder.** Built with the ladder's own rule inside Z[i,phi], level sizes are 3 -> 5 -> 5 -> 5. It stops at the five-state set, because `i*C` closes on `{+-1, +-i}` and `1/C` stays inside it, while `1/0` and `1/inf` are the infinite states, outside the finite set. So the ladder does not grow under that rule. Growth needs the operator behind `i', i''`, which the posts leave open.

## 6. The hybrid, labelled against the axioms

| Element | Status |
|---|---|
| Rings (A,B) -> (B,A+B), FIRE/WATER inverses, Cassini parity, tower mod a Mersenne prime, 4096-bit strand | axiom (A7, A14, A19, A21) |
| Lock word = parity + ring bits, healing by ring neighbours, no counter/length/tag/ack | axiom (A21: parity is the clock) |
| Origin (0,0) as a state, division and reduction by zero total | axiom (A0, A1, A11) |
| `ae4_mix` (the group check, DNA address) | built from FIRE (A7) and the tower (A19); the absorb/key framing and the output-byte selection are engineering choices |
| 9-bit symbol (7 angle bits, 2 radius bits), 8-step group, 2^22 DNA table, hit-run coding | engineering choices; no axiom fixes these numbers |
| Group check on the last step of 8 | engineering choice |
| `t_mod(a,0) = 0` | choice under A9 (the alternative `a mod 0 = a` is open) |
| Rest of the sinkhole (TLS, DNSSEC via OpenSSL) | outside zchg:// / hdgl://, untouched |
