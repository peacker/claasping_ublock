# Result-to-artifact map

This map is written for an anonymous research artifact. It makes no claim that
an absent log, witness, or search script has been reproduced. `scripts/fse/`
contains the portable checks that accompany the current submission draft.
The certificate README retains section numbers from the longer manuscript;
the FSE draft presents the same hub proof in its integral-analysis section and
certificate-data appendix.
The integral work requires CLAASP `develop`; the quasidifferential check
requires CLAASP `feature/quasidifferential-implementation`. The two older SAT
search scripts should be checked against the current `develop` API before
their output is included in a release manifest.

| Result in paper | Producer/model | Present output and independent check | Reproduction status |
| --- | --- | --- | --- |
| Eleven-round two-subset limit for uBlock-256, using a relaxed hub | CLAASP two-subset MILP model; search driver still awaited | `certificate/trails_P.jsonl` and `trails_T.jsonl` contain all 512 trails. `certificate/verify.py` checks every transition, endpoint, and 65,536 joins. `scripts/fse/check_certificate_claasp.py` compares the round data with CLAASP. | **Finite certificate verified** locally; search regeneration and logs pending. |
| Ten full rounds plus the next S-box layer | Same hub and 256 additional Q trails | `certificate/trails_Q.jsonl` and `certificate/verify.py` check the 256 half-round trails and all P--Q joins | **Finite certificate verified** locally; search regeneration and logs pending. |
| Nine-round uBlock-128 dimension-127 integrals, including 32 shifted cubes | CLAASP two-subset MILP model | `scripts/fse/scan_fixed_bit_integrals.py` has the 32-cube, 32-output default configuration | Producer present; complete output and solver metadata still needed. |
| Ten-round uBlock-256 integral rows | CLAASP two-subset MILP model | `scripts/fse/scan_fixed_bit_integrals.py` accepts the 256-bit case and selected bits | Producer present; row-specific output still needed. |
| Two-round fixed-key differential example | CLAASP quasidifferential model | `scripts/fse/check_two_round_quasi_bounded.py` checks that one specified zero-mask weight-16 trail exists | Bounded presence check. It does not establish a master-key distribution. |
| Six- and seven-round independent-round-key differential tables | CLAASP quasidifferential and endpoint characteristic enumeration | Original per-trail logs and signed-sum recomputation absent | Incomplete; seven-round values are bounded by the stated search window. |
| Differential characteristic rows | CLAASP SAT XOR-differential model | `scripts/find_lower_differential_ublock.sage`; candidate JSON/log files under `results/differential_trails/128/` and `/256/` | Candidate outputs present; a row-by-row input/output/optimality manifest is missing. |
| Differential–linear construction rows | CLAASP SAT differential–linear model | `scripts/find_lower_differential_linear.sage`; candidate JSON/log files under `results/differential_linear_trails/128/` and `/256/` | Candidate outputs present; a row-by-row input/output manifest is missing. |
| Linear and clustering rows | CLAASP linear and differential models | Candidate logs in `results/linear_trails/`; `scripts/fse/recompute_cluster_table.py` checks all six bounded clustering rows against `results/differential_cluster_effect/` | Cluster postprocessing now reproducible; producer scripts and optimality evidence remain incomplete. |
| Related-key impossible differential observations | CLAASP SAT models | Four JSON files in `results/related_key_impossible_differential_trails/` | Outputs present; producer scripts and completeness conditions are absent. |
| Twelve-round multi-cube key-recovery estimates | Nine-round integral certificate plus an assumed wrong-key survivor model | Paper equations only | Conditional analysis, not a complete attack or executable recovery. |

## Representative trail rows

These paths are unique filename patterns in this snapshot. The logs contain
reported search outputs, but a filename and one found trail are not by
themselves an optimality certificate.

| Paper row | Candidate raw log |
| --- | --- |
| uBlock-128/128, 7-round differential weight 119 | `results/differential_trails/128/*r7__119weight*` |
| uBlock-256/256, 6-round differential weight 171 | `results/differential_trails/256/*r6__171weight*` |
| uBlock-128/128, 7-round linear weight 63 | `results/linear_trails/128/*r7__63weight*` |
| uBlock-256/256, 6-round linear weight 86 | `results/linear_trails/256/*r6__86weight*` |
| uBlock-128/128, 9-round differential–linear split 6–1–2, weight 114 | `results/differential_linear_trails/128/*r9_6-1-2__114weight*` |
| uBlock-256/256, 8-round differential–linear split 4–1–3, weight 124 | `results/differential_linear_trails/256/*r8_4-1-3__124weight*` |
| Clustering, rounds 3/4/5, 128-bit | `results/differential_cluster_effect/r3/`, `/r4/`, `/r5/` |
| Clustering, rounds 3/4/5, 256-bit | `results/differential_cluster_effect/r3_256/`, `/r4_256/`, `/r5_256/` |

Some four-round uBlock clustering logs have `ballet` in their filenames. Their
nonempty records identify the uBlock CLAASP cipher and share the same endpoint
differences as the adjacent uBlock-named buckets. The postprocessor checks the
model identifier in each nonempty file and checks complete, disjoint weight
coverage. The original filenames are retained for provenance. Two table values
change by 0.001 when recomputed from the listed trail weights: the three-round
uBlock-256 row is 24.313 and the five-round uBlock-256 row is 111.927.

## Present checks

Run from this repository root. The sample and full-certificate checkers use
standard Python; the bounded quasidifferential check needs Sage and CLAASP.

```sh
python3 certificate/verify.py
python3 scripts/fse/verify_sample_trail.py
python3 scripts/fse/recompute_cluster_table.py
PYTHONPATH=/path/to/claasp sage -c 'exec(open("scripts/fse/check_certificate_claasp.py").read())'
PYTHONPATH=/path/to/claasp sage -c 'exec(open("scripts/fse/check_two_round_quasi_bounded.py").read())'
```

The first command checks the complete 768-trail certificate. The second checks
the worked example independently. The third recomputes the six cluster values
from listed CLAASP trails. The fourth confirms that the certificate's S-box
and all 65,536 linear-matrix entries agree with CLAASP. The final command is
only a bounded quasidifferential presence check.

## Before anonymous release

Add one machine-readable manifest entry for each reported numerical row:
variant, round count, bit numbering, key model, endpoint/cube, solver and
options, script command, raw output, and checker verdict. Verify the export
without `.git` or personal paths, account names, hostnames, and metadata.
