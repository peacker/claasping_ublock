# Checks of ub_zr.py before any long run.
#   1. linear layer: the two derivations agree (asserted on import); block structure of the matrix
#   2. S-box: 2SDP table size (CLAASP reports 42 minimal transitions for uBlock)
#   3. the exact linear-layer rule (direct and inverse side) agrees with Sage's GF(2) determinant on random
#      transitions of low and high weight, and every cut returned is violated by the transition
#   4. known distinguisher: 10 rounds, constant bit 1, output bit 3 -> B (COPY/XOR only, exact rule, exact rule
#      with the zero matching through M^-1)
# Usage (from the folder integral_11r_generation): UB_THREADS=5 sage -python search/selftest.py
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ub_zr import (BS, FULL, ROW, ROWI, SDP_MIN, TrailModel, cube_vec, cut_spec, cut_value, log,  # noqa: E402
                   support, vec, wt, zr_cuts, zr_valid)

THREADS = int(os.getenv("UB_THREADS", "5"))
ok = True

# 1. block structure: connected components of the bipartite graph rows-columns
parent = list(range(2 * BS))


def find(u):
    while parent[u] != u:
        parent[u] = parent[parent[u]]
        u = parent[u]
    return u


for i in range(BS):
    for t in range(BS):
        if (ROW[i] >> (BS - 1 - t)) & 1:
            parent[find(i)] = find(BS + t)
blocks = {}
for u in range(2 * BS):
    blocks.setdefault(find(u), []).append(u)
sizes = sorted((sum(1 for u in b if u < BS), sum(1 for u in b if u >= BS)) for b in blocks.values())
log(f"linear layer: both derivations agree; {len(blocks)} blocks, (rows, columns) per block {sorted(set(sizes))}")
pos_ok = all(((ROW[i] >> (BS - 1 - t)) & 1) == 0 or i % 4 == t % 4 for i in range(BS) for t in range(BS))
log(f"bit position inside the nibble kept by the linear layer: {pos_ok}")
ok &= pos_ok

# 2. S-box table
n_min = sum(len(v) for v in SDP_MIN.values())
log(f"S-box 2SDP minimal transitions: {n_min} (expected 42)")
ok &= n_min == 42

# 3. the exact rule against Sage's GF(2) determinant, on random transitions (a, b) of equal weight that the
#    COPY/XOR model allows (b = images of a under a random matching of the matrix entries)
import random  # noqa: E402
from sage.all import GF, matrix  # noqa: E402
random.seed(2026)
agree = valid_seen = invalid_seen = high_seen = 0
pairs = []
for trial in range(3000):
    w = random.choice([1, 2, 3, 4, 6, 8, 12, 16, 24, 32])
    cols = random.sample(range(BS), w)
    rows, used = [], set()
    for t in cols:
        cand = [i for i in range(BS) if (ROW[i] >> (BS - 1 - t)) & 1 and i not in used]
        if not cand:
            break
        i = random.choice(cand)
        used.add(i)
        rows.append(i)
    if len(rows) != w:
        continue
    pairs.append((vec(cols), vec(rows)))
# high weight: zero positions matched through M^-1 at random, weight 200 to 255
for trial in range(1500):
    z = random.choice([1, 2, 3, 4, 8, 16, 32, 56])
    zrows = random.sample(range(BS), z)
    zcols, used = [], set()
    for t in zrows:
        cand = [i for i in support(ROWI[t]) if i not in used]
        if not cand:
            break
        i = random.choice(cand)
        used.add(i)
        zcols.append(i)
    if len(zcols) == z:
        pairs.append((FULL ^ vec(zrows), FULL ^ vec(zcols)))
for a, b in pairs:
    sub = matrix(GF(2), [[(ROW[i] >> (BS - 1 - t)) & 1 for t in support(a)] for i in support(b)])
    exact = sub.det() == 1
    cuts = zr_cuts(a, b)
    agree += (zr_valid(a, b) == exact) and ((not cuts) == exact)
    valid_seen += exact
    invalid_seen += not exact
    high_seen += wt(a) > BS // 2
    for spec in [cut_spec(k, idx) for k, idx in cuts]:  # every cut returned must be violated by (a, b)
        val, rhs = cut_value(spec, a, b)
        assert val < rhs, "cut not violated by the invalid transition"
n = valid_seen + invalid_seen
log(f"exact rule vs Sage determinant: {agree}/{n} agree ({valid_seen} valid, {invalid_seen} singular, "
    f"{high_seen} of weight > {BS // 2}, checked on the inverse side)")
ok &= agree == n and invalid_seen > 0 and valid_seen > 0 and high_seen > 0

# 4. known balanced bit
for zr, zm in ((False, False), (True, False), (True, True)):
    t0 = time.time()
    mdl = TrailModel(10, threads=THREADS, zr=zr, zero_matching=zm)
    b = time.time() - t0
    mdl.set_input(cube_vec([1]))
    mdl.set_output_unit(3)
    v, st, sec, tr = mdl.solve()
    log(f"10R const{{1}} -> output bit 3, exact rule {zr}, zero matching {zm}: {v} (status {st}, build {b:.1f}s, "
        f"solve {sec:.1f}s), "
        f"expected B")
    ok &= v == "B"
    mdl.dispose()

log("SELFTEST " + ("PASSED" if ok else "FAILED"))
sys.exit(0 if ok else 1)
