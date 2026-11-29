#!/bin/bash
# The whole search behind the hub and the trails in the folder certificate, in a new
# workspace folder, then verify.py on the trails found. At most 4 Gurobi threads at any time.
#
# Usage (from the folder integral_11r_generation):
#   UB_REPO=/path/to/claasp bash search/run_all.sh WORKSPACE [first]
# WORKSPACE: a folder that does not exist yet; search/ and verify/ are copied there, and all results go there
#            (WORKSPACE/search/results/, the hub and trails in WORKSPACE/verify/, logs in WORKSPACE/logs/).
# first:     also repeat the first full 11-round search and its 16 sampled output bits (about 2 hours more).
# On macOS, keep the machine awake: caffeinate -ims bash search/run_all.sh WORKSPACE
SRC=$(cd "$(dirname "$0")/.." && pwd)
WS=${1:?usage: bash search/run_all.sh WORKSPACE [first]}
FIRST=${2:-}
if [ -e "$WS" ]; then echo "$WS exists already; give a new folder"; exit 1; fi
mkdir -p "$WS" && WS=$(cd "$WS" && pwd)
cp -R "$SRC/search" "$SRC/verify" "$WS/" && rm -rf "$WS/search/records" "$WS/search/results"
cd "$WS" || exit 1
LOG=$WS/logs
mkdir -p "$LOG"
SUM=$LOG/run_log.txt
export PYTHONDONTWRITEBYTECODE=1

note() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$SUM"; }

missing_p() {  # cubes i without a trail P_i for hub $1, comma separated
  python3 - "$1" <<'EOF'
import glob, hashlib, json, sys
hid = hashlib.sha1(sys.argv[1].encode()).hexdigest()[:12]
have = set()
for p in glob.glob(f"search/results/lean_reduce_{hid}*.jsonl") + glob.glob(f"search/results/hub_{hid}_reduce*.jsonl"):
    for line in open(p):
        if line.strip():
            r = json.loads(line)
            if r.get("verdict") == "U" and "x" in r:
                have.add(r["index"])
print(",".join(str(c) for c in range(256) if c not in have))
EOF
}

missing_q() {  # bits m without a checked trail Q_m, comma separated
  python3 - <<'EOF'
import json, os
p = "search/results/last_sbox_units.jsonl"
have = {r["m"] for r in (json.loads(l) for l in open(p) if l.strip()) if r["verdict"] == "U" and r["checked"]} \
    if os.path.exists(p) else set()
print(",".join(str(m) for m in range(256) if m not in have))
EOF
}

lean_workers() {  # $1 = hub, $2 = time limit per cube, $3 = cubes (optional): 4 single-thread workers
  for w in 1 2 3 4; do
    UB_THREADS=1 UB_TAG=w$w UB_TL=$2 sage -python search/lean_campaign.py $1 7 $3 >> "$LOG/lean_w$w.log" 2>&1 &
    sleep 30
  done
  wait
}

note "workspace $WS"

# 0. checks of the model
UB_THREADS=4 sage -python search/selftest.py > "$LOG/selftest.log" 2>&1
if ! tail -1 "$LOG/selftest.log" | grep -q "SELFTEST PASSED"; then note "STOP: selftest failed (logs/selftest.log)"; exit 1; fi
note "step 0 done: selftest passed"

# 1. Algorithm 3 (the hub H and the trails T_j)
UB_THREADS=4 sage -python search/grow_hub.py 4 > "$LOG/grow_r4.log" 2>&1
if ! python3 -c "import json,sys; r=json.loads(open('search/results/grow_r4.jsonl').readlines()[-1]); sys.exit(r['phase'] != 'final' or r['not_reached'] != [])"; then
  note "STOP: Algorithm 3 did not end with a hub that reaches every e_j (search/results/grow_r4.jsonl)"
  exit 1
fi
python3 search/assemble_verify.py > "$LOG/assemble_1.log" 2>&1
H=$(cat verify/hub.txt)
note "step 1 done: Algorithm 3, hub $H"

# 2. the trails P_i: 4 single-thread workers (900 s per cube, 1800 s on the retry pass), then derive.py
lean_workers $H 900
sage -python search/derive.py $H 7 > "$LOG/derive.log" 2>&1
M=$(missing_p $H)
note "step 2 done: trails P_i; cubes still open: [${M}]"

# 3. open cubes, if any: the small model with 3600 s (7200 s retry), then the model from CLAASP with 4 threads
if [ -n "$M" ]; then
  lean_workers $H 3600 $M
  sage -python search/derive.py $H 7 >> "$LOG/derive.log" 2>&1
  M=$(missing_p $H)
  note "step 3a done: small model with 3600 s; cubes still open: [${M}]"
fi
if [ -n "$M" ]; then
  UB_THREADS=4 UB_TL=7200 sage -python search/hub_campaign.py reduce $H 7 $M > "$LOG/hub_campaign_reduce.log" 2>&1
  sage -python search/derive.py $H 7 >> "$LOG/derive.log" 2>&1
  M=$(missing_p $H)
  note "step 3b done: model from CLAASP; cubes still open: [${M}]"
fi

# 4. the trails Q_m for every m (4 threads), once more with a longer limit for any left
BITS=$(python3 -c "print(','.join(map(str, range(256))))")
sage -python search/last_sbox_units.py search/results/last_sbox_units.jsonl $BITS 600 > "$LOG/last_sbox_units.log" 2>&1
MQ=$(missing_q)
if [ -n "$MQ" ]; then
  sage -python search/last_sbox_units.py search/results/last_sbox_units.jsonl $MQ 3600 >> "$LOG/last_sbox_units.log" 2>&1
  MQ=$(missing_q)
fi
note "step 4 done: trails Q_m; bits still open: [${MQ}]"

# 5. the hub and the trails in verify/, and the check
python3 search/assemble_verify.py > "$LOG/assemble_final.log" 2>&1
python3 verify/verify.py > "$LOG/verify.log" 2>&1
note "step 5 done: verify/verify.py, exit $?: $(tail -1 "$LOG/verify.log")"

# 6. optional: the first full 11-round search and the 16 sampled output bits of its state after round 7
if [ "$FIRST" = "first" ]; then
  UB_THREADS=4 sage -python search/find_trail.py 11 1 3 14400 >"$LOG/find_trail_11_1_3.log" 2>&1
  X7=$(python3 -c "import json; r=[json.loads(l) for l in open('search/results/trails.jsonl') if l.strip()]; r=[x for x in r if x['verdict']=='U']; print(r[-1]['x'][7] if r else '')")
  if [ -n "$X7" ]; then
    UB_THREADS=4 UB_TL=1800 sage -python search/hub_campaign.py target $X7 4 0,1,2,3,64,65,66,67,130,131,200,201,202,203,254,255 \
      > "$LOG/first_hub_16_bits.log" 2>&1
  fi
  note "step 6 done: first search, state after round 7 $X7"
fi
note "ALL DONE"
