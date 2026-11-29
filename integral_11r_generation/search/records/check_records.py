"""Recomputes the numbers that the paper states about the search, from the records in this folder, and checks
that every trail in the certificate folder is the trail that the programs wrote.
Plain Python 3, no other software. Usage:  python3 check_records.py PATH_TO_CERTIFICATE_FOLDER"""
import collections
import glob
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) != 2 or not os.path.isfile(os.path.join(sys.argv[1], "verify.py")):
    sys.exit("usage: python3 check_records.py PATH_TO_CERTIFICATE_FOLDER (the folder with verify.py and the trails)")
sys.path.insert(0, os.path.abspath(sys.argv[1]))
import verify as V  # noqa: E402


def records(name):
    with open(os.path.join(HERE, name)) as f:
        return [json.loads(line) for line in f if line.strip()]


def states(hexes):
    return [int(h, 16) for h in hexes]


observed = {}


def show(text, value):
    observed[text] = value
    print("%-78s %s" % (text, value))


hub_hex = V.read("hub.txt").strip()
hub = int(hub_hex, 16)
P, T, Q = V.load("trails_P.jsonl", "i"), V.load("trails_T.jsonl", "j"), V.load("trails_Q.jsonl", "m")

with open(os.path.join(HERE, "selftest.log")) as f:
    show("self-test of the model (selftest.log)", f.read().strip().endswith("SELFTEST PASSED"))

# the first full 11-round search (find_trail.py 11 1 3), and the state after round 7 of its trail
first = [r for r in records("trails.jsonl") if r["rounds"] == 11 and r["const"] == [1] and r["target"] == 3][-1]
x, a = states(first["x"]), states(first["a"])
show("first search: valid 11-round trail from R_1 to e_3",
     V.trail_problem(x, a, 11) is None and x[0] == V.FULL ^ V.bit(1) and x[-1] == V.bit(3))
show("  ZR inequalities added during the search, solver seconds", (first["cuts_added"], first["seconds"]))
show("  weight of its state after round 7", V.wt(x[7]))
x7 = "%064x" % x[7]
sampled = records("hub_%s_target.jsonl" % hashlib.sha1(x7.encode()).hexdigest()[:12])
ok = all(r["hub"] == x7 and r["verdict"] == "U" and states(r["x"])[0] == x[7] and int(r["x"][-1], 16) == V.bit(r["index"])
         and V.trail_problem(states(r["x"]), states(r["a"]), 4) is None for r in sampled)
show("  output bits j sampled, each e_j reached from that state in 4 rounds", (len(sampled), ok))

# Algorithm 3 with r_2 = 4 and the bits 0, 1, ..., 255 (grow_hub.py 4): the hub and the trails T_j
run = records("grow_r4.jsonl")
steps = [r for r in run if r["phase"] == "grow"]
show("Algorithm 3: bits in the order 0..255", [r["bit"] for r in steps] == list(range(256)))
show("  bits where Feas failed and Max was called, with the weight returned",
     [(r["bit"], r["H_weight"]) for r in steps if not r["kept"]])
show("  final hub equals the given hub.txt", run[-1]["phase"] == "final" and run[-1]["H"] == hub_hex)
show("  final check: bits not reached from H", run[-1]["not_reached"])
show("  every given T_j is the trail of bit j",
     all(T[r["bit"]] == (states(r["trail_x"]), states(r["trail_a"])) for r in steps))
show("  T_j that start above H (j, weight of the start)", [(j, V.wt(T[j][0][0])) for j in range(256) if T[j][0][0] != hub])

# the trails P_i: 4 workers of lean_campaign.py (small model), deriving trails from other cubes when possible
hid = hashlib.sha1(hub_hex.encode()).hexdigest()[:12]
reduce_ = [r for f in sorted(glob.glob(os.path.join(HERE, "lean_reduce_%s_w*.jsonl" % hid)))
           for r in records(os.path.basename(f))]
show("P_i: records of the 4 workers, by verdict", dict(collections.Counter(r["verdict"] for r in reduce_)))
found = {r["index"]: r for r in reduce_ if r["verdict"] == "U"}
show("  one trail for each cube, and every given P_i is that trail",
     len(found) == sum(r["verdict"] == "U" for r in reduce_) == 256
     and all(P[i] == (states(r["x"]), states(r["a"])) for i, r in found.items()))
show("  by MILP (small model), derived from the trail of another cube",
     (sum(r["model"] == "lean" for r in found.values()), sum(r["model"] == "derived" for r in found.values())))
show("  every derived P_i equals the trail it was derived from, from s_1 on",
     all(P[i][0][1:] == P[r["derived_from"]][0][1:] and P[i][1][1:] == P[r["derived_from"]][1][1:]
         for i, r in found.items() if r["model"] == "derived"))

# the trails Q_m (last_sbox_units.py for every m)
last = records("last_sbox_units.jsonl")
show("Q_m: found by MILP and checked again (last_sbox_units.py)", sum(r["verdict"] == "U" and r["checked"] for r in last))
show("  every given Q_m is that trail",
     sorted(r["m"] for r in last) == list(range(256))
     and all(Q[r["m"]] == (states(r["x"][:4]), states(r["a"][:4])) for r in last))

seconds = (sum(r["check_seconds"] + r.get("grow_seconds", 0) for r in steps) + sum(r["seconds"] for r in reduce_)
           + sum(r["seconds"] for r in last))
show("solver hours of the searches that found the trails (Algorithm 3, P_i, Q_m)", round(seconds / 3600, 1))

expected = {
    "self-test of the model (selftest.log)": True,
    "first search: valid 11-round trail from R_1 to e_3": True,
    "  ZR inequalities added during the search, solver seconds": (2040, 7153.95),
    "  weight of its state after round 7": 34,
    "  output bits j sampled, each e_j reached from that state in 4 rounds": (16, True),
    "Algorithm 3: bits in the order 0..255": True,
    "  bits where Feas failed and Max was called, with the weight returned": [(0, 43), (3, 38)],
    "  final hub equals the given hub.txt": True,
    "  final check: bits not reached from H": [],
    "  every given T_j is the trail of bit j": True,
    "  T_j that start above H (j, weight of the start)": [(0, 43), (1, 43), (2, 43)],
    "P_i: records of the 4 workers, by verdict": {"U": 256, "T": 1},
    "  one trail for each cube, and every given P_i is that trail": True,
    "  by MILP (small model), derived from the trail of another cube": (72, 184),
    "  every derived P_i equals the trail it was derived from, from s_1 on": True,
    "Q_m: found by MILP and checked again (last_sbox_units.py)": 256,
    "  every given Q_m is that trail": True,
    "solver hours of the searches that found the trails (Algorithm 3, P_i, Q_m)": 5.9,
}
for label, value in expected.items():
    if observed.get(label) != value:
        sys.exit("RECORD CHECK FAILED: %s (expected %r, got %r)" % (label, value, observed.get(label)))
print("ALL RECORD CHECKS PASSED")
