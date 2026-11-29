# Trails Q_m to the unit vectors at the last S-box output: for each bit m, look for a
# trail H = x_7 -> a_7 -> ... -> x_10 -> a_10 = e_m of 3 rounds and a half, that is, a 4-round model with the input
# fixed to H and the last S-box output fixed to e_m. Each trail found is checked again with verify/verify.py.
# Usage (from the folder integral_11r_generation): sage -python search/last_sbox_units.py OUT BITS TL      (4 threads)
# BITS: comma list. Needs the same CLAASP as the other search programs (see README.md).
# In OUT, "x" and "a" include the last linear layer; a trail Q_m keeps x_0, ..., x_3 as "s" and a_0, ..., a_3 as
# "s_prime".
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "search"))
sys.path.insert(0, os.path.join(ROOT, "verify"))
from ub_zr import TrailModel, hexs  # noqa: E402
import verify as V  # noqa: E402

out = sys.argv[1]
bits = [int(b) for b in sys.argv[2].split(",")]
tl = float(sys.argv[3])
hub = int(open(os.path.join(ROOT, "verify", "hub.txt")).read().strip(), 16)

mdl = TrailModel(4, threads=4, time_limit=tl)
mdl.set_input(hub)
mdl._free_output()
with open(out, "a") as f:
    for m in bits:
        for i in range(256):
            mdl.a[3][i].LB = mdl.a[3][i].UB = int(i == m)
        v, st, sec, tr = mdl.solve(time_limit=tl)
        rec = {"m": m, "verdict": v, "status": st, "seconds": round(sec, 1)}
        if v == "U":
            xs, as_ = tr
            ok = V.trail_problem(xs[:4], as_, 3, half=True) is None and xs[0] == hub and as_[3] == V.bit(m)
            rec.update({"checked": ok, "x": [hexs(x) for x in xs], "a": [hexs(a) for a in as_]})
        f.write(json.dumps(rec) + "\n")
        f.flush()
        print(m, v, round(sec, 1), rec.get("checked"), flush=True)
