# Write verify/hub.txt and verify/trails_{T,P,Q}.jsonl from the search results in search/results/.
#   hub.txt, trails_T.jsonl: results/grow_r4.jsonl (grow_hub.py 4)
#   trails_P.jsonl: the reduce results of that hub (lean_campaign.py, hub_campaign.py reduce, derive.py)
#   trails_Q.jsonl: results/last_sbox_units.jsonl (last_sbox_units.py)
# A file is written only when all 256 trails are there. Then run verify/verify.py.
# Usage (from the folder integral_11r_generation): python3 search/assemble_verify.py
import glob
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "search", "results")
VERIFY = os.path.join(ROOT, "verify")


def records(path):
    return [json.loads(line) for line in open(path) if line.strip()]


def write(name, key, trails):
    if sorted(trails) != list(range(256)):
        missing = sorted(set(range(256)) - set(trails))
        print(f"{name}: {len(trails)} of 256 trails, not written; missing {missing[:20]}{' ...' if len(missing) > 20 else ''}")
        return
    with open(os.path.join(VERIFY, name), "w") as f:
        for k in range(256):
            s, s_prime = trails[k]
            f.write(json.dumps({key: k, "s": s, "s_prime": s_prime}) + "\n")
    print(f"{name}: 256 trails written")


grow = records(os.path.join(RESULTS, "grow_r4.jsonl"))
final = grow[-1]
assert final["phase"] == "final" and final["not_reached"] == [], "grow_hub.py has not finished with a valid hub"
hub = final["H"]
with open(os.path.join(VERIFY, "hub.txt"), "w") as f:
    f.write(hub + "\n")
print(f"hub.txt: {hub} (weight {bin(int(hub, 16)).count('1')})")
write("trails_T.jsonl", "j", {r["bit"]: (r["trail_x"], r["trail_a"]) for r in grow if r["phase"] == "grow"})

hid = hashlib.sha1(hub.encode()).hexdigest()[:12]
P = {}
for path in sorted(glob.glob(os.path.join(RESULTS, f"lean_reduce_{hid}*.jsonl"))
                   + glob.glob(os.path.join(RESULTS, f"hub_{hid}_reduce*.jsonl"))):
    for r in records(path):
        if r.get("verdict") == "U" and "x" in r:
            P.setdefault(r["index"], (r["x"], r["a"]))
write("trails_P.jsonl", "i", P)

q_path = os.path.join(RESULTS, "last_sbox_units.jsonl")
Q = {}
if os.path.exists(q_path):
    Q = {r["m"]: (r["x"][:4], r["a"][:4]) for r in records(q_path) if r["verdict"] == "U" and r["checked"]}
write("trails_Q.jsonl", "m", Q)
