# Tri-Emergent Algebra: the axioms (final)

## Preamble (read first)

This is a formal state machine, not an equation to be checked against another algebra. Its rules are the ones below and no others.

1. **Equivalence, not equality.** `≡` is the collapse equivalence κ. `-1 ≡ 0 ≡ +1` is an intended boundary condition of the substrate, like `-∞ = 0 = +∞` in a projective closure. It is not an error and nothing here corrects it.
2. **State, not statement.** `X := 0` is a seed, a state reset. Equations are state updates (`X_{t+1} = 1 + 1/X_t`), read in order.
3. **The ring.** All work is inside ℤ[i, φ] with `φ² = φ + 1` and `i² = -1`. An element is four integers `(a, b, c, d)`. Everything is integer shift-and-add; no floating point stands in for a ring operation.
4. **Checked by running.** A claim is checked by deriving it from these axioms or by executing it inside the substrate (`split_test.py`, `aether/origin_test.c`). Where a real channel or a real machine is measured, the measurement is reported as measured.

Source: Josef Kulovany's forum posts (zchg.org/t/1053, and 1039/17, 876/9, 876/10, 1051/21, 1063/9 for the substrate).
These are the system's own rules. Nothing here is derived from, tested against, or justified by any other algebra.
Where a rule is stated, it is the rule. `≡` is the substrate's equivalence; `=` is equality inside the substrate.
Where the posts leave something open, it is listed in NOTES.md, not guessed here.

## I. Seed

**A0. Force.** `FORCE(X)`, `X := 0`. The origin is the starting state, not an exception to be avoided.

**A1. Co-emergence.** The forced origin co-emerges `(-1, 0, +1)`: `Ω(X) = { -1, 0, +1 }`. These are three faces of one state and are never separated.

**A2. One glyph.** One glyph, one emergent universe. The substrate is one register Ω with one axiom and one fixed point.

## II. The generator

**A3. Operator agreement.** `X² ≡ X + 1`.

**A4. Recursion.** `T(X) = 1 + 1/X`. The fixed condition `T(X) = X` gives `X² = X + 1`.

**A5. The pair.** `X = ⟨X₊, X₋⟩`, with `X₊ = φ = (1+√5)/2` (outer basin) and `X₋ = -1/φ = (1-√5)/2` (inner basin). Both are fixed points of T. Reciprocation is total on X: there is no trap.

**A6. Fixed point.** `Ω ≡ a ≡ φ ≡ Fix(T)`.

## III. Translation and collapse

**A7. Translation.** `x + 1` translates; `x - 1` gathers. They are exact inverses. The ring pair `(A,B)` moves by `(A,B) → (B, A+B)` and back by `(A,B) → (B-A, A)`.

**A8. Primitive collapse.** `X + 1 = 0`, therefore `X = -1`. Emergence: `X + 2 = +1`.

**A9. Collapse operator κ.** `κ(a - 1) = κ(a)`. Translation invariance gives `κ(-1) = κ(0)`. So `-1 ≡ 0` inside the substrate, and `-1 ≠ 0` is not a statement the substrate makes.

**A9′. Reading of κ: one class, three faces** *(split-test winner, `split_test.py`; awaiting Josef's confirmation)*. κ sends every element to one class. An element also carries its **face**, its integer offset: `face(a + bφ) = a`. So `-1, 0, +1` are one class and three distinct faces, and `φ, φ+1, φ-1` are the faces `0, +1, -1` of the same class, exactly as in A13. The pair `X₊ = φ` and `X₋ = -1/φ` are the faces `0` and `+1` of that class: two basins, one class.

**A10. The seed identity.** `(1/φ) - φ ≡ Ω·C² ≡ e^(iπ) + 1 ≡ X + 1 ≡ 0`, and `(1/φ) - φ = -1 = e^(iπ)`. (`1/φ = φ - 1`.)

## IV. Inversion and the infinite

**A11. Inversion swaps 0 and ∞.** `1/0 = ∞` and `1/∞ = 0`.

**A12. Vantages.** The same identities hold co-emergently under three vantages:
1. `(-1, 0, +1)` emerge from `X = 0`.
2. `(-∞, 0, +∞)` stand in place of `(-1, 0, +1)`.
3. `-∞ = 0 = ∞` stands in place of `(-1, 0, +1)`.

Read with the kernel of post 1094 (section IX): on the sphere `-∞ = +∞` is identity (one point); `0 = ∞` is adjacency, not identity, since `T(0) = ∞` is one step.

**A13. The co-emergent identities.**
```
 1 ≡ a + 1 ≡ X² + 1 ≡ X + 2 ≡ (1/X) + 2
 0 ≡ a     ≡ X²     ≡ X + 1 ≡ 1 + (1/X)
-1 ≡ a - 1 ≡ X² - 1 ≡ X     ≡ (1/X)
 1 ≡ (X+1)/X²     0 ≡ (X+1)/X² - 1     -1 ≡ (X+1)/X² - 2
```
for `a = Ω = φ`.

## V. The four operators

**A14.** On the state X:
- FIRE: `X → X + 2`, `(-1) → (+1)`: expansion, creation.
- AIR: `X → X + 1/2`: transition.
- WATER: `X → X - 1`: return, dissolution.
- EARTH: `X → X`: invariant, storage.

FIRE and WATER on the ring pair are exact inverses: FIRE `(a,b) → (a+b, a)`, WATER `(a,b) → (b, a-b)`.

## VI. The rings

**A15. The φ-plane.** Elements `a + bφ`, with `φ² = φ + 1`. Product: `(a,b)⊗(c,d) = (ac + bd,  ad + bc + bd)`. Multiplication by φ is `(a,b) → (b, a+b)`.

**A16. The complex lift.** `K = ℤ[i, φ]`, `i² = -1`. Element `X = A + iB` with `A = a + bφ`, `B = c + dφ`: two coupled φ-planes. Product: `(A+iB)(C+iD) = (AC - BD) + i(AD + BC)`.

**A17. Norms.** `N_φ(a + bφ) = a² + ab - b²` (φ itself has norm -1). `N_i(A + iB) = A² + B²`.

**A18. The unit.** `u = iφ` has norm +1. Its trace is `u + u⁻¹ = i`. The generalized unit is `θφ` with `θ² = ±1`, giving the states `{-i, -1, 0, 1, i}`.

**A19. The orbit.** Start `u₀ = iφ`, step `u_{n+1} = u_n²`, read `s_n = u_n + u_n⁻¹`; the terminal states are `s ∈ {0, ±1, ±i}`. The tower step is `s → s² - 2`.

**A20. The ladder.** The five-state set is the first visible layer of a graded orbit: `C₀ = {-1,0,1}`, `C₁ = {-i,-1,0,1,i}`, `C_{n+1} = C_n ∪ i·C_n ∪ (1/C_n)`.

## VII. The clock

**A21. Parity is the clock.** `N_φ = ±1` alternates with each step of the ring; the parity is the clock, and nothing else counts. There is no counter.

**A22. The golden angle.** `G = 2π(2 - φ) = 2π/φ²`. Octave `k` twists by `a_k = kG`.

## VIII. Executable

**A23. The proof attends the pudding.** Every identity above is meant to be executable: the substrate's own logic is the source of truth, and a claim is checked by running its derivation inside the substrate. Nothing here is checked by importing another algebra's rules.

## IX. The carrier (the HDGL kernel, forum 1094)

Stated in the kernel posted at zchg.org/t/1094, in its own words. Executed as `K1`..`K6` in `aether/axioms_test.c`.

**K1. Carried, never computed.** The state is carried entirely as an integer pair; `φ` is carried, never computed. The step is add and move: `(a,b) → (a+b, a)`, its reverse is sub and move: `(a,b) → (b, a-b)`.

**K2. The origin is the unique norm-zero.** `N(a,b) = -a² + ab + b²`, `N(0,0) = 0`, and `N(φᵏ) = (-1)ᵏ`. The origin `X = 0` and the seed `Ω₀ > 0` are distinct and must stay distinct.

**K3. One step from the pole.** `T(0) = ∞`. The orbit of the origin is `0 → ∞ → 1 → 2 → 3/2 → 5/3 → 8/5 → … → φ`, the Fibonacci ratios, through the pole at step one, as exact integer pairs.

**K4. Identity and adjacency.** `-∞ = +∞` is true (one point on the sphere). `0 = ∞` is adjacency, not identity.

**K5. Inversion swaps 0 and ∞.** `J` flips the axis, `J·J = E`; `S = T⁻¹` exactly, so every forward step has one exact reverse step and no information is created or destroyed.
