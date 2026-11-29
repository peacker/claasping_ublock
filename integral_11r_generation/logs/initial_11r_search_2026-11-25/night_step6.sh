#!/bin/bash
# Night run of 2026-11-25: only step 6 of run_all.sh (the first full 11-round search, const bit 1 -> output
# bit 3, and the 16 sampled output bits of its state after round 7), on CLAASP develop 1a9d179a5, 4 threads,
# time limit 21600 s (6 h) instead of 7200 s. Fresh workspace, empty cut pool.
WS=$(cd "$(dirname "$0")" && pwd)
cd "$WS" || exit 1
export UB_REPO=/path/to/claasp
export PYTHONDONTWRITEBYTECODE=1
LOG=$WS/logs
SUM=$LOG/run_log.txt
note() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$SUM"; }

note "workspace $WS, UB_REPO $UB_REPO"
UB_THREADS=4 sage -python search/find_trail.py 11 1 3 21600 > "$LOG/find_trail_11_1_3.log" 2>&1
X7=$(python3 -c "import json; r=[json.loads(l) for l in open('search/results/trails.jsonl') if l.strip()]; r=[x for x in r if x['verdict']=='U']; print(r[-1]['x'][7] if r else '')")
note "step 6a done: $(tail -1 "$LOG/find_trail_11_1_3.log")"
if [ -n "$X7" ]; then
  UB_THREADS=4 UB_TL=1800 sage -python search/hub_campaign.py target $X7 4 0,1,2,3,64,65,66,67,130,131,200,201,202,203,254,255 \
    > "$LOG/first_hub_16_bits.log" 2>&1
  note "step 6b done: 16 bits from the state after round 7 $X7: $(tail -1 "$LOG/first_hub_16_bits.log")"
fi
note "ALL DONE"
