# Grow a hub backwards from the output unit vectors (keyless uBlock-256, 2SDP, exact linear layer).
#
# Start with H = all ones (or a given hub). For each output bit j in turn, find h <= H, h != 0, that reaches e_j in
# R2 rounds, with wt(h) as large as possible (a time limit per solve is allowed: any incumbent is a valid trail), and
# set H <- h. At the end H <= h_j for every j processed, and h_j reaches e_j, so by monotonicity H reaches every e_j.
# Bits that H already reaches are skipped (a feasibility solve first: if H -> e_j has a valid trail, H is kept).
# A final pass re-checks H -> e_j for every j directly (feasibility), as a test of the monotonicity argument.
#
# Usage (from the folder integral_11r_generation):
#   UB_THREADS=5 sage -python search/grow_hub.py R2 [BITS] [START_HUB_HEX]
# Per-solve limit UB_TL (default 300 s). Progress in results/grow_r<R2>.jsonl (resumable: H is taken from the last
# record).
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ub_zr import BS, FULL, TrailModel, hexs, log, unit, wt  # noqa: E402

THREADS = int(os.getenv("UB_THREADS", "5"))
TL = float(os.getenv("UB_TL", "300"))
TL_CHECK = float(os.getenv("UB_TL_CHECK", "60"))  # the plain check is often slower than the maximisation
ZM = os.getenv("UB_ZM", "0") == "1"  # zero matching through M^-1
HERE = os.path.dirname(os.path.abspath(__file__))

R2 = int(sys.argv[1])
if len(sys.argv) > 2 and sys.argv[2] != "all":
    a, b = sys.argv[2].split("-") if "-" in sys.argv[2] else (sys.argv[2], sys.argv[2])
    bits = list(range(int(a), int(b) + 1)) if "-" in sys.argv[2] else [int(x) for x in sys.argv[2].split(",")]
else:
    bits = list(range(BS))
H = int(sys.argv[3], 16) if len(sys.argv) > 3 else FULL
out = os.path.join(HERE, "results", f"grow_r{R2}.jsonl")
os.makedirs(os.path.dirname(out), exist_ok=True)
done = []
if os.path.exists(out):
    done = [json.loads(line) for line in open(out) if line.strip()]
    if done:
        H = int(done[-1]["H"], 16)
done_bits = {rec["bit"] for rec in done if rec["phase"] == "grow"}

t0 = time.time()
mdl = TrailModel(R2, threads=THREADS, time_limit=TL, zero_matching=ZM)
log(f"grow hub over {R2} rounds, start weight {wt(H)}, {len(bits)} bits, built in {time.time() - t0:.1f}s, "
    f"Threads={THREADS}, TL={TL}s, TL_CHECK={TL_CHECK}s, zero matching {ZM}")
with open(out, "a") as f:
    for j in bits:
        if j in done_bits:
            continue
        mdl.set_output_unit(j)
        mdl.set_input(H)
        v, st, sec, tr = mdl.solve(time_limit=TL_CHECK)
        rec = {"phase": "grow", "bit": j, "H_before_weight": wt(H), "kept": v == "U", "check": v,
               "check_seconds": round(sec, 2)}
        if v != "U":
            mdl.set_input_below_maximize(H)
            v2, st2, sec2, tr2 = mdl.solve(time_limit=TL)
            rec.update({"grow": v2, "grow_status": st2, "grow_seconds": round(sec2, 2)})
            if v2 != "U":
                rec["H"] = hexs(H)
                f.write(json.dumps(rec) + "\n")
                log(f"bit {j}: no h <= H reaches e_{j} ({v2}, status {st2}); stopping")
                sys.exit(1)
            h = tr2[0][0]
            assert h & ~H == 0 and h != 0 and tr2[0][-1] == unit(j)
            H = h
            rec["trail_x"] = [hexs(x) for x in tr2[0]]
            rec["trail_a"] = [hexs(a) for a in tr2[1]]
        else:
            rec["trail_x"] = [hexs(x) for x in tr[0]]
            rec["trail_a"] = [hexs(a) for a in tr[1]]
        rec["H"] = hexs(H)
        rec["H_weight"] = wt(H)
        f.write(json.dumps(rec) + "\n")
        f.flush()
        log(f"bit {j}: {'kept' if rec['kept'] else 'shrunk'} H, weight {wt(H)} (check {v} {sec:.1f}s"
            + (f", grow {rec['grow']} status {rec['grow_status']} {rec['grow_seconds']}s" if not rec["kept"] else "")
            + f"), pool {len(mdl.pool)}")
    # final direct check
    mdl.set_input(H)
    bad = []
    for j in bits:
        mdl.set_output_unit(j)
        v, st, sec, tr = mdl.solve(time_limit=TL)
        if v != "U":
            bad.append((j, v, st))
    f.write(json.dumps({"phase": "final", "H": hexs(H), "H_weight": wt(H), "bits": len(bits), "not_reached": bad}) + "\n")
    log(f"FINAL hub weight {wt(H)}: {hexs(H)}; direct check, bits not reached: {bad}")
