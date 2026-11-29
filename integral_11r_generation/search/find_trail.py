# Full-round search for a valid 2SDP trail (exact linear layer) from a cube to an output unit vector.
# Usage (from the folder integral_11r_generation):
#   UB_THREADS=5 sage -python search/find_trail.py ROUNDS CONST TARGETS [TIME_LIMIT]
#   CONST = constant plaintext bits, comma separated (e.g. 1); TARGETS = output bits, comma separated.
# The model is built once and reused for the targets. Each result is appended to results/trails.jsonl:
# verdict (U = valid trail, B = no valid trail, T = time limit, E = other), Gurobi status, seconds, number of
# cuts added, and for U the trail (S-box layer inputs x_0..x_R, with x_R the output, and outputs a_0..a_{R-1}).
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ub_zr import TrailModel, cube_vec, hexs, log, wt  # noqa: E402

THREADS = int(os.getenv("UB_THREADS", "5"))
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "trails.jsonl")

R = int(sys.argv[1])
const = [int(c) for c in sys.argv[2].split(",")]
targets = [int(j) for j in sys.argv[3].split(",")]
tl = float(sys.argv[4]) if len(sys.argv) > 4 else None

os.makedirs(os.path.dirname(OUT), exist_ok=True)
t0 = time.time()
mdl = TrailModel(R, threads=THREADS, time_limit=tl)
log(f"{R} rounds, constant bits {const}, built in {time.time() - t0:.1f}s, Threads={THREADS}, TimeLimit={tl}")
mdl.set_input(cube_vec(const))
for j in targets:
    mdl.set_output_unit(j)
    v, st, sec, tr = mdl.solve()
    rec = {"rounds": R, "const": const, "target": j, "verdict": v, "status": st, "seconds": round(sec, 2),
           "cuts_added": mdl.cuts_added_last, "pool_size": len(mdl.pool)}
    if tr is not None:
        xs, as_ = tr
        rec["x"] = [hexs(x) for x in xs]
        rec["a"] = [hexs(a) for a in as_]
        rec["weights_x"] = [wt(x) for x in xs]
    with open(OUT, "a") as f:
        f.write(json.dumps(rec) + "\n")
    log(f"const {const} -> bit {j}: {v} (status {st}, {sec:.1f}s, {mdl.cuts_added_last} new cuts, pool {len(mdl.pool)})"
        + (f", weights {rec['weights_x']}" if tr is not None else ""))
