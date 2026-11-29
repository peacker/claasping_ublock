# uBlock-256, 11 rounds: the programs that found the hub and the trails of the certificate

These programs found the hub H and the 768 trails in `../certificate`. They are not needed to check the
proof: for that, run `python3 verify.py` in `../certificate`.


## Software

- CLAASP, develop branch at commit `1a9d179a5`. The programs use only `UblockBlockCipher`,
  `MilpTwoSubsetDivisionPropertyModel` and `binary_matrix_of_linear_component` from it. The exact rule for
  the linear layer (Zhang and Rijmen) is added to the CLAASP model as lazy cuts, in `search/ub_zr.py`.
- SageMath 9.7 (Python 3.10.5) and Gurobi 12.0.2, with a licence.
- Our runs: an Apple M1 Max laptop, with at most 4 Gurobi threads at any time.


## Run

From this folder:

    UB_REPO=/path/to/claasp bash search/run_all.sh WORKSPACE [first]

`WORKSPACE` is a new folder for the results. At the end, the hub and the trails found are in
`WORKSPACE/verify/`, checked by `verify.py`. The run takes about 2 hours. With `first`, the script also repeats
the initial full 11-round search, about 2 more hours.

| step | what                                                   | program                           | threads and time limits                                   |
|------|--------------------------------------------------------|-----------------------------------|-----------------------------------------------------------|
| 0    | checks of the model                                    | `selftest.py`                     | 4 threads                                                 |
| 1    | the hub H and the trails T_j (4 rounds)                | `grow_hub.py 4`                   | 4 threads, 60 s and 300 s per solve (`UB_TL_CHECK`, `UB_TL`) |
| 2    | the trails P_i (7 rounds)                              | `lean_campaign.py`, `derive.py`   | 4 workers of 1 thread, 900 s per cube, 1800 s on the retry |
| 3    | only for cubes still open after step 2                 | `lean_campaign.py`, `hub_campaign.py` | 3600 s (7200 s retry), then 4 threads and 7200 s      |
| 4    | the trails Q_m (3.5 rounds)                            | `last_sbox_units.py`              | 4 threads, 600 s per bit, then 3600 s for any bit left    |
| 5    | the check                                              | `verify/verify.py`                | no solver                                                 |
| 6    | with `first` only: the initial full 11-round search and its 16 sampled output bits | `find_trail.py`, `hub_campaign.py` | 4 threads, 14400 s, then 1800 s per bit |

The hub search of step 1 is called Algorithm 3 in the scripts and in the logs.

A new run may give other trails, for example since four searches run at the same time and share what they
learn. Every set that passes `verify.py` proves the result.


## Records and logs of the run that gave the certificate

- `search/records/`: what the programs wrote in the two runs below (the trails found, with the solver status,
  time and number of cuts; the files are listed at the end). From this folder,
  `python3 search/records/check_records.py ../certificate` recomputes from them the numbers about the search
  (hub weights 43 and 38, 72 trails P_i by MILP and 184 derived, 5.9 solver hours, the initial search) and
  checks that every trail in `../certificate` is the trail the programs wrote.
- `logs/develop_run_2026-11-24/`: the logs of `run_all.sh` on 24 Nov 2026, the run that gave the hub and the
  768 trails of the certificate. `run_log.txt` is the summary, `grow_r4.log` the hub search, `lean_w1.log` to
  `lean_w4.log` the four workers for the P_i (they also made the 184 derived P_i, so `derive.log` finds
  nothing left), `last_sbox_units.log` the Q_m and `verify.log` the check. In this run step 6 stopped at its
  time limit, then 7200 s, without a trail (`find_trail_11_1_3.log`), so it was run again on its own:
- `logs/initial_11r_search_2026-11-25/`: step 6 alone, with a time limit of 21600 s (`night_step6.sh`). It
  found the trail from R_1 to e_3 in 7154 s, and its state after round 7 (weight 34) reached all 16 sampled
  output bits. Its records are `search/records/trails.jsonl` and `search/records/hub_6ded61c296d0_target.jsonl`.
  Since then, `run_all.sh` uses 14400 s for this step.

Only the local paths and the Gurobi licence lines were removed from the logs.


## The files in `search/records/`

| file | written by | content |
|------|------------|---------|
| `grow_r4.jsonl` | `grow_hub.py 4` | the hub search: for each output bit j, how H changed and the trail T_j (`trail_x`, `trail_a`), then a final line with the hub |
| `lean_reduce_5bb17df10307_w1.jsonl` to `_w4.jsonl` | `lean_campaign.py`, workers 1 to 4 | the trails P_i, 72 by MILP and 184 derived from the trail of another cube (`derived_from`). `5bb17df10307` is the id of the hub H (the first 12 hex digits of the SHA-1 of its hex). The one line with verdict T is cube 58, which hit its 900 s limit and then got a derived trail |
| `last_sbox_units.jsonl` | `last_sbox_units.py` | the trails Q_m, one line for each bit m |
| `trails.jsonl` | `find_trail.py` | the initial full 11-round trail from R_1 to e_3, with all its states and the weight after each round |
| `hub_6ded61c296d0_target.jsonl` | `hub_campaign.py` (target) | the trails from the weight-34 state after round 7 of that trail to the 16 sampled output bits (`6ded61c296d0` is the id of that state) |
| `selftest.log` | `selftest.py` | the output of step 0 |
| `check_records.py` | | recomputes the numbers about the search from these files and compares the trails with `../certificate` |

In the records a trail is stored as `x` (the inputs of the S-box layers) and `a` (their outputs). In
`../certificate` the same states are called `s` and `s_prime`; for the Q_m, the records also keep the state
after the last linear layer, which the certificate leaves out.
