# Hub method for keyless uBlock-256 (2SDP, exact linear layer), after Zhang et al. (DCC 2026, Prop. 4).
#
# A hub h is a division property at the start of round r1. If
#   (reduce) every cube R_i (all plaintext bits active except bit i) reaches some non-zero h' <= h in r1 rounds,
#   (target) h reaches every output unit vector e_j in r2 rounds,
# then every R_i reaches every e_j in r1 + r2 rounds, so no integral distinguisher based on the two-subset
# division property exists for r1 + r2 rounds (Theorem 2 of Zhang et al.). The relaxation h' <= h is sound:
# 2SDP propagation is monotone (S-box table and the exact linear rule), so a non-zero h' <= h reaches every
# unit vector that h reaches.
#
# Usage (from the folder integral_11r_generation):
#   UB_THREADS=5 sage -python search/hub_campaign.py target HUB_HEX R2 [BITS]
#   UB_THREADS=5 sage -python search/hub_campaign.py reduce HUB_HEX R1 [CONSTS]
# BITS / CONSTS: comma-separated list or a range a-b (default 0-255). Results go to
# results/hub_<first 12 hex digits of sha1(hub)>_{target,reduce}.jsonl (last record of an index wins); the run is
# resumable and retries T and E. TIME_LIMIT per solve: UB_TL (default 1800 s).
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ub_zr import BS, TrailModel, cube_vec, hexs, log, wt  # noqa: E402

THREADS = int(os.getenv("UB_THREADS", "5"))
TL = float(os.getenv("UB_TL", "1800"))
ZM = os.getenv("UB_ZM", "0") == "1"  # zero matching through M^-1
HERE = os.path.dirname(os.path.abspath(__file__))


def parse_list(s):
    if "-" in s and "," not in s:
        a, b = s.split("-")
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in s.split(",")]


def load(path):
    done = {}
    if os.path.exists(path):
        for line in open(path):
            if line.strip():
                rec = json.loads(line)
                done[rec["index"]] = rec
    return done


mode, hub_hex, rounds = sys.argv[1], sys.argv[2].lower(), int(sys.argv[3])
indices = parse_list(sys.argv[4]) if len(sys.argv) > 4 else list(range(BS))
assert mode in ("target", "reduce") and len(hub_hex) == BS // 4
hub = int(hub_hex, 16)
hid = hashlib.sha1(hub_hex.encode()).hexdigest()[:12]
out = os.path.join(HERE, "results", f"hub_{hid}_{mode}.jsonl")
os.makedirs(os.path.dirname(out), exist_ok=True)
done = load(out)
todo = [i for i in indices if i not in done or done[i]["verdict"] in ("T", "E")]
log(f"{mode}: hub {hub_hex} (weight {wt(hub)}, id {hid}), {rounds} rounds, {len(todo)} of {len(indices)} to do, "
    f"Threads={THREADS}, TL={TL}s, zero matching {ZM}")
if todo:
    t0 = time.time()
    mdl = TrailModel(rounds, threads=THREADS, time_limit=TL, zero_matching=ZM)
    log(f"model built in {time.time() - t0:.1f}s")
    if mode == "target":
        mdl.set_input(hub)
    else:
        mdl.set_output_below(hub)
    with open(out, "a") as f:
        for i in todo:
            if mode == "target":
                mdl.set_output_unit(i)
            else:
                mdl.set_input(cube_vec([i]))
            v, st, sec, tr = mdl.solve()
            rec = {"index": int(i), "verdict": v, "status": st, "seconds": round(sec, 2),
                   "cuts_added": mdl.cuts_added_last, "pool_size": len(mdl.pool), "hub": hub_hex, "rounds": rounds}
            if tr is not None:
                rec["x"] = [hexs(x) for x in tr[0]]
                rec["a"] = [hexs(a) for a in tr[1]]
            f.write(json.dumps(rec) + "\n")
            f.flush()
            extra = f", reached weight {wt(tr[0][-1])}" if (tr is not None and mode == "reduce") else ""
            log(f"{mode} {i}: {v} (status {st}, {sec:.1f}s, {mdl.cuts_added_last} new cuts, pool {len(mdl.pool)}){extra}")
done = load(out)
counts = {k: sum(1 for i in indices if i in done and done[i]["verdict"] == k) for k in "UBTE"}
log(f"SUMMARY {mode} hub {hid}: U={counts['U']} B={counts['B']} T={counts['T']} E={counts['E']} of {len(indices)}; "
    f"not reached: {[i for i in indices if i in done and done[i]['verdict'] != 'U']}")
