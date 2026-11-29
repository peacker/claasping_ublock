# Reduce campaign with the lean model (lean.py): does each cube R_i reach a non-zero h' <= hub in R1 rounds?
# Every trail found is checked by ub_zr.verify_trail and stored (hex states), so each "U" line is a checked trail.
#
# Usage (from the folder integral_11r_generation):
#   UB_THREADS=4 sage -python search/lean_campaign.py HUB_HEX R1 [CONSTS]
# CONSTS: comma-separated list or a range a-b (default 0-255), in the given order (a > b runs downwards).
# Environment: UB_TL (time limit per cube, default 900 s), UB_STATIC (add all cuts with 2..UB_STATIC rows per
# block up front, default 0; 2 gave no gain on 1 thread), UB_POOL_LAZY (0 = pool cuts as ordinary
# constraints, default 0), UB_TAG (suffix of the output file and of the pool file, for parallel jobs), UB_POOL
# (this job's cut-pool file, default results/pool[_<tag>].jsonl). All results/pool*.jsonl files are read at start;
# the job's own file is extended after each cube.
# Output: results/lean_reduce_<hub id>[_<tag>].jsonl, one line per cube (last line of a cube wins); resumable,
# T and E are tried again. A cube with a stored "U" trail in any results file of this hub is skipped (checked again
# before each cube), and so is a cube whose trail can be derived from a stored trail of its nibble (derive.py;
# the derived trail is stored). So the cubes are taken in the order 4k+2, 4k+1, 4k+3, 4k (stable within the given
# order): a trail of 4k+2 always gives one for 4k. With UB_TL_FORCE > 0 (default 0 = off), for a cube 4k+2 whose
# 4k+1 is still open, the first S-box output in that nibble is first fixed to 1101 for UB_TL_FORCE seconds, since
# such a trail also gives one for 4k+1; off because it was infeasible for cubes 58 and 62 (B in about 60 s): with
# 1101 the state after round 1 has weight 255, a 6-round problem. Parallel jobs on one machine share the work: a
# job claims a cube by a file in
# results/claims_<hub id>/ and skips cubes claimed by a live job; a claim left by a killed job is taken over.
# Cubes that hit the time limit are tried once more at the end of the run with UB_TL_RETRY (default 2 * UB_TL).
import glob
import hashlib
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from derive import derive, derived_record, stored_trails  # noqa: E402
from lean import LeanModel  # noqa: E402
from ub_zr import BS, cube_vec, hexs, load_pool, log, save_pool, wt  # noqa: E402

THREADS = int(os.getenv("UB_THREADS") or "4")
TL = float(os.getenv("UB_TL") or "900")
TL_RETRY = float(os.getenv("UB_TL_RETRY") or str(2 * TL))  # second pass over the cubes that hit the time limit
TL_FORCE = float(os.getenv("UB_TL_FORCE") or "0")
STATIC = int(os.getenv("UB_STATIC") or "0")
POOL_LAZY = int(os.getenv("UB_POOL_LAZY") or "0")
TAG = os.getenv("UB_TAG", "")
HERE = os.path.dirname(os.path.abspath(__file__))
POOL_FILE = os.getenv("UB_POOL", os.path.join(HERE, "results", "pool" + (f"_{TAG}" if TAG else "") + ".jsonl"))


def parse_list(s):
    if "-" in s and "," not in s:
        a, b = int(s.split("-")[0]), int(s.split("-")[1])
        step = 1 if a <= b else -1
        return list(range(a, b + step, step))
    return [int(x) for x in s.split(",")]


hub_hex, r1 = sys.argv[1].lower(), int(sys.argv[2])
consts = parse_list(sys.argv[3]) if len(sys.argv) > 3 else list(range(BS))
hub = int(hub_hex, 16)
hid = hashlib.sha1(hub_hex.encode()).hexdigest()[:12]
os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
out = os.path.join(HERE, "results", f"lean_reduce_{hid}" + (f"_{TAG}" if TAG else "") + ".jsonl")
CLAIMS = os.path.join(HERE, "results", f"claims_{hid}")
os.makedirs(CLAIMS, exist_ok=True)
HOST = socket.gethostname()


def claim(c):
    """Claim cube c for this job. False if a live job holds it. Claims are only valid on the machine that wrote them
    (never copy results/claims_*); the host name is not compared, since macOS changes it with the network."""
    path = os.path.join(CLAIMS, str(c))
    for _ in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                pid = int(open(path).read().split()[-1])
            except (OSError, ValueError, IndexError):
                return False  # being written by another job
            try:
                os.kill(pid, 0)
                return False
            except ProcessLookupError:  # left by a killed job: take it over
                try:
                    os.remove(path)
                except FileNotFoundError:
                    pass
                continue
            except PermissionError:
                return False
        os.write(fd, f"{HOST} {os.getpid()}".encode())
        os.close(fd)
        return True
    return False


def release(c):
    try:
        os.remove(os.path.join(CLAIMS, str(c)))
    except FileNotFoundError:
        pass


settled = stored_trails(hid)
todo = sorted([c for c in consts if c not in settled], key=lambda c: [2, 1, 3, 0].index(c % 4))
pool = {}
for path in glob.glob(os.path.join(HERE, "results", "pool*.jsonl")) + [POOL_FILE]:
    pool.update(load_pool(path))
log(f"lean reduce: hub {hub_hex} (weight {wt(hub)}, id {hid}), {r1} rounds, {len(todo)} of {len(consts)} to do, "
    f"Threads={THREADS}, TL={TL}s, static cuts up to {STATIC} rows, pool {len(pool)} (lazy {POOL_LAZY}), out {out}")
if todo:
    t0 = time.time()
    mdl = LeanModel(r1, threads=THREADS, time_limit=TL, pool=pool, static_cut_size=STATIC, pool_lazy=POOL_LAZY)
    mdl.set_output_below(hub)
    log(f"model built in {time.time() - t0:.1f}s")

    def solve_and_store(f, c, tl, first_sbox=None):
        """Solve cube c, with the first S-box output of its nibble fixed to first_sbox if given, and store the
        record. A failed attempt with first_sbox fixed is stored as Bfix / Tfix: it says nothing about the cube."""
        mdl.set_input(cube_vec([c]))
        mdl.fix_first_sbox_output(c // 4, first_sbox)
        v, st, sec, tr = mdl.solve(time_limit=tl)
        mdl.fix_first_sbox_output(c // 4, None)
        rec = {"index": int(c), "verdict": v if first_sbox is None or v == "U" else v + "fix", "status": st,
               "seconds": round(sec, 2), "hub": hub_hex, "rounds": r1, "time_limit": tl, "candidates": mdl.n_mipsol,
               "rejected": mdl.n_rejected, "new_cuts": mdl.cuts_added_last, "pool_size": len(mdl.pool),
               "model": "lean"}
        if first_sbox is not None:
            rec["first_sbox"] = f"{first_sbox:04b}"
        if tr is not None:
            rec["x"] = [hexs(x) for x in tr[0]]
            rec["a"] = [hexs(a) for a in tr[1]]
        f.write(json.dumps(rec) + "\n")
        f.flush()
        save_pool(mdl.pool, POOL_FILE)
        log(f"cube {c}: {rec['verdict']} (status {st}, {sec:.1f}s, limit {tl:.0f}s, {mdl.n_rejected} rejected, "
            f"{mdl.cuts_added_last} new cuts, pool {len(mdl.pool)})"
            + (f", first S-box output fixed to {first_sbox:04b}" if first_sbox is not None else "")
            + (f", reached weight {wt(tr[0][-1])}" if tr else ""))
        return v

    timed_out = []
    with open(out, "a") as f:
        for tl, cubes in [(TL, todo), (TL_RETRY, timed_out)]:
            for c in list(cubes):
                if cubes is todo and not claim(c):
                    continue
                trails = stored_trails(hid)
                d = None if c in trails else derive(c, trails, r1)
                if c in trails or d:
                    if d:
                        f.write(json.dumps(derived_record(c, *d, hub_hex, r1)) + "\n")
                        f.flush()
                        log(f"cube {c}: U derived from the trail of cube {d[0]}")
                    release(c)
                    continue
                v = None
                if cubes is todo and c % 4 == 2 and TL_FORCE > 0 and c - 1 not in trails:
                    v = solve_and_store(f, c, TL_FORCE, 0b1101)  # such a trail also gives one for 4k+1 and 4k
                if v != "U":
                    v = solve_and_store(f, c, tl)
                if v == "T" and cubes is todo:
                    timed_out.append(c)  # keeps its claim until the retry pass
                else:
                    release(c)
