# Trails for free: a stored trail x_0 -> a_0 -> x_1 -> ... of cube c' gives one for cube c whenever R_c has a valid
# first S-box transition to some a_0' with a_0' -> x_1 valid (Zhang-Rijmen rule); from x_1 on the trail is kept.
# R_c is 1111 in every nibble but nibble k = c // 4, and 1111 -> 1111 is the only transition from 1111, so a_0' is
# 1111 everywhere but nibble k, where it is any valid output v of the weight-3 input of R_c (2SDP table:
# 0111 -> {0010, 0110, 0111, 1001, 1011, 1101, 1111}, 1011 -> {1011, 1100, 1101, 1111}, 1101 -> {0110, 1101, 1111},
# 1110 -> {0011, 0100, 0101, 1110, 1111}). Same nibble as c': for example a trail of 4k+2 (with 0110 or 1101) is
# one of 4k with a_0' = a_0. Other nibbles: since M^-1 = N^-1 (x) I_4, a_0' -> x_1 is valid iff the zero
# positions of x_1 lie in row k of N^-1 in the right pattern. Every derived trail is checked in full by
# verify_trail.
#
# Usage: sage -python search/derive.py HUB_HEX R1
# Output: results/lean_reduce_<hub id>_derived.jsonl ("model": "derived", "derived_from": c').
import glob
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ub_zr import BS, FULL, SDP_VALID, cube_vec, log, verify_trail, wt, zr_valid  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def stored_trails(hid):
    """index -> record, for every stored "U" trail of this hub (the records with a checked trail)."""
    trails = {}
    for path in glob.glob(os.path.join(HERE, "results", f"lean_reduce_{hid}*.jsonl")) + \
            glob.glob(os.path.join(HERE, "results", f"hub_{hid}_reduce*.jsonl")):
        for line in open(path):
            if line.strip():
                rec = json.loads(line)
                if rec.get("verdict") == "U" and "x" in rec:
                    trails[rec["index"]] = rec
    return trails


def derive(c, trails, rounds):
    """(c', xs, as_) for a valid trail from R_c that follows the stored trail of cube c' from x_1 on, or None."""
    k, u = c // 4, 15 ^ (8 >> (c % 4))
    for c2, rec in sorted(trails.items()):
        if c2 == c or len(rec["a"]) != rounds:
            continue
        x1 = int(rec["x"][1], 16)
        for v in range(16):
            a0 = FULL ^ ((15 ^ v) << (BS - 4 - 4 * k))
            if not SDP_VALID[u][v] or wt(a0) != wt(x1) or not zr_valid(a0, x1):
                continue
            xs = [cube_vec([c])] + [int(h, 16) for h in rec["x"][1:]]
            as_ = [a0] + [int(h, 16) for h in rec["a"][1:]]
            if verify_trail(xs, as_)[0]:
                return c2, xs, as_
    return None


def derived_record(c, c2, xs, as_, hub_hex, rounds):
    return {"index": int(c), "verdict": "U", "status": 2, "seconds": 0.0, "hub": hub_hex, "rounds": rounds,
            "model": "derived", "derived_from": int(c2),
            "first_sbox": f"{(as_[0] >> (BS - 4 - 4 * (c // 4))) & 15:04b}",
            "x": [f"{x:064x}" for x in xs], "a": [f"{a:064x}" for a in as_]}


if __name__ == "__main__":
    hub_hex, r1 = sys.argv[1].lower(), int(sys.argv[2])
    hid = hashlib.sha1(hub_hex.encode()).hexdigest()[:12]
    trails = stored_trails(hid)
    out = os.path.join(HERE, "results", f"lean_reduce_{hid}_derived.jsonl")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    new = []
    with open(out, "a") as f:
        for c in range(BS):
            if c in trails:
                continue
            d = derive(c, trails, r1)
            if d:
                f.write(json.dumps(derived_record(c, *d, hub_hex, r1)) + "\n")
                new.append((c, d[0]))
    log(f"derived {len(new)} cubes (cube <- from): {new}; stored before: {len(trails)}, now {len(trails) + len(new)}")
    log(f"still open ({BS - len(trails) - len(new)}): "
        f"{sorted(set(range(BS)) - set(trails) - {c for c, _ in new})}")
