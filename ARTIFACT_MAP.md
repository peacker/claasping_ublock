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
| Differential characteristic rows | CLAASP SAT XOR-differential model | `scripts/find_lower_differential_ublock.sage` | Search script present; exact row logs and optimum certificates are not mapped yet. |
| Differential–linear construction rows | CLAASP SAT differential–linear model | `scripts/find_lower_differential_linear.sage` | Search script present; row-specific logs and constraints are not mapped yet. |
| Linear and clustering rows | CLAASP linear and differential models | No corresponding producer scripts or raw logs in this package | Incomplete |
| Related-key impossible differential observations | CLAASP SAT models | Four JSON files in `results/related_key_impossible_differential_trails/` | Outputs present; producer scripts and completeness conditions are absent. |
| Twelve-round multi-cube key-recovery estimates | Nine-round integral certificate plus an assumed wrong-key survivor model | Paper equations only | Conditional analysis, not a complete attack or executable recovery. |

## Present checks

Run from this repository root. The sample and full-certificate checkers use
standard Python; the bounded quasidifferential check needs Sage and CLAASP.

```sh
python3 certificate/verify.py
python3 scripts/fse/verify_sample_trail.py
PYTHONPATH=/path/to/claasp sage -c 'exec(open("scripts/fse/check_certificate_claasp.py").read())'
PYTHONPATH=/path/to/claasp sage -c 'exec(open("scripts/fse/check_two_round_quasi_bounded.py").read())'
```

The first command checks the complete 768-trail certificate. The second checks
the worked example independently. The third confirms that the certificate's
S-box and all 65,536 linear-matrix entries agree with CLAASP. The final command
is only a bounded quasidifferential presence check.

## Before anonymous release

Add one machine-readable manifest entry for each reported numerical row:
variant, round count, bit numbering, key model, endpoint/cube, solver and
options, script command, raw output, and checker verdict. Verify the export
without `.git` or personal paths, account names, hostnames, and metadata.
