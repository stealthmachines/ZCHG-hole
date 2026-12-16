"""split_test.py - split-test the readings of the collapse operator kappa against the axioms of AXIOMS.md.

Everything is exact integer arithmetic in Z[phi]: an element a + b*phi is the pair (a, b), phi*phi = phi + 1.
No floats, no other algebra. A reading is a function k(x) giving the class of x; a state may also carry a face.
Each check is one of the axiom's own statements; nothing is compared with any outside rule.
"""
def add(x, y): return (x[0] + y[0], x[1] + y[1])
def mul(x, y): return (x[0]*y[0] + x[1]*y[1], x[0]*y[1] + x[1]*y[0] + x[1]*y[1])
ZERO, ONE, MONE, PHI = (0, 0), (1, 0), (-1, 0), (0, 1)
INVPHI = (-1, 1)               # 1/phi = phi - 1
NEG_INVPHI = (1, -1)           # -1/phi = 1 - phi
sub1 = lambda x: add(x, MONE)
add1 = lambda x: add(x, ONE)

readings = {
    "R0 no collapse (identity)":            (lambda x: x,        lambda x: x[0]),
    "R1 quotient by integers, keep b":      (lambda x: x[1],     lambda x: x[0]),
    "R2 cyclic trinary: a mod 3":           (lambda x: x[0] % 3, lambda x: x[0]),
    "R3 quotient by phi-translation, keep a": (lambda x: x[0],   lambda x: x[0]),
    "R4 total collapse, no face":           (lambda x: 0,        lambda x: 0),
    "R5 one class, face = integer offset a": (lambda x: 0,       lambda x: x[0]),
}

def checks(k, face):
    c = {}
    c["A9   k(-1) = k(0) = k(+1)"]                       = k(MONE) == k(ZERO) == k(ONE)
    c["A10  (1/phi) - phi is -1, and -1 = 0"]            = add(INVPHI, (0, -1)) == MONE and k(MONE) == k(ZERO)
    c["A13  0 = a = phi, a+1 = +1, a-1 = -1 (a = phi)"]  = k(PHI) == k(ZERO) and k(add1(PHI)) == k(ONE) and k(sub1(PHI)) == k(MONE)
    c["A3/A0 seed: X=0 in X^2 = X+1 gives 0 = 1"]       = k(mul(ZERO, ZERO)) == k(add1(ZERO))
    c["A1   the three faces -1, 0, +1 stay distinct"]    = len({face(MONE), face(ZERO), face(ONE)}) == 3
    c["A5   the two basins phi and -1/phi stay distinct"] = face(PHI) != face(NEG_INVPHI) or k(PHI) != k(NEG_INVPHI)
    c["A5   both are fixed points of T: x*x = x + 1"]    = all(mul(x, x) == add1(x) for x in (PHI, NEG_INVPHI))
    c["A7   translate and gather are exact inverses"]    = all(sub1(add1(x)) == x for x in (ZERO, PHI, NEG_INVPHI))
    return c

rows = None
print("%-40s" % "reading", end="")
names = list(checks(*readings["R0 no collapse (identity)"]).keys())
for i in range(len(names)): print(" %2d" % (i+1), end="")
print("  passed")
best = []
for name, (k, face) in readings.items():
    c = checks(k, face); n = sum(c.values())
    print("%-40s" % name, end="")
    for v in c.values(): print("  Y" if v else "  .", end="")
    print("  %d/%d" % (n, len(c))); best.append((n, name))
print("\nchecks:")
for i, nm in enumerate(names): print(" %2d  %s" % (i+1, nm))
print("\nwinner:", max(best)[1])
