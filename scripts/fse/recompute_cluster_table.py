"""Recompute bounded clustering entries from saved CLAASP search logs.

Run from the artifact root with standard Python:

    python3 scripts/fse/recompute_cluster_table.py /path/to/differential_cluster_effect

This sums the listed characteristic probabilities from the CLAASP logs and
checks that the saved weight buckets cover the reported window once each. It
does not rerun the trail search or establish that a characteristic outside the
stated window is absent.
"""

import argparse
import math
import re
from collections import Counter
from pathlib import Path


ROWS = (
    ("r3", 128, 3, 26, 50, 25.708),
    ("r4", 128, 4, 52, 70, 48.245),
    ("r5", 128, 5, 74, 92, 69.904),
    ("r3_256", 256, 3, 26, 46, 24.313),
    ("r4_256", 256, 4, 68, 90, 65.857),
    ("r5_256", 256, 5, 116, 131, 111.927),
)

ROUND6_ROWS = (
    ("r6", 128, 6, 96, 118),
    ("r6_256", 256, 6, 170, 198),
)


def compute_row(root, directory, block, rounds, first_weight, last_weight):
    files = sorted((root / directory).glob("xor_differential_weight__*"))
    if not files:
        raise ValueError(f"no CLAASP weight logs in {directory}")
    covered = Counter()
    pairs = set()
    trail_weights = []
    for path in files:
        match = re.search(r"__geq(None|\d+)_leq(\d+)", path.name)
        if match is None:
            raise ValueError(f"weight range missing from {path}")
        lower = first_weight if match.group(1) == "None" else int(match.group(1))
        upper = int(match.group(2))
        if lower > upper:
            raise ValueError(f"invalid weight range in {path}")
        covered.update(range(lower, upper + 1))
        endpoints = re.findall(r"0x[0-9a-f]+", path.name)
        if len(endpoints) != 2:
            raise ValueError(f"expected two endpoint differences in {path}")
        pairs.add(tuple(endpoints))
        content = path.read_text()
        weight_line = content.splitlines()[0].strip()
        listed = [float(value) for value in re.findall(r"'total_weight': ([0-9.]+)", content)]
        if any(weight < lower or weight > upper for weight in listed):
            raise ValueError(f"trail weight outside the file's range in {path}")
        if not weight_line.startswith("Weight: "):
            raise ValueError(f"reported weight missing from {path}")
        weight_text = weight_line.removeprefix("Weight: ")
        if weight_text != "None":
            expected_cipher = f"'cipher': ublock_p{block}_k{block}_o{block}_r{rounds}"
            if expected_cipher not in content[:500]:
                raise ValueError(f"trail cipher differs from uBlock in {path}")
            if not listed:
                raise ValueError(f"nonempty bucket has no listed trails in {path}")
            reference = min(listed)
            bucket = reference - math.log2(math.fsum(2 ** (reference - w) for w in listed))
            if abs(bucket - float(weight_text)) >= 0.001:
                raise ValueError(f"bucket summary differs from listed trails in {path}")
            trail_weights.extend(listed)
        elif listed:
            raise ValueError(f"empty bucket lists trails in {path}")
    if len(pairs) != 1:
        raise ValueError(f"multiple endpoint pairs in {directory}")
    if covered != Counter(range(first_weight, last_weight + 1)):
        raise ValueError(f"weight buckets have a gap or overlap in {directory}")
    if not trail_weights:
        raise ValueError(f"no endpoint trails in {directory}")
    reference = min(trail_weights)
    effective = reference - math.log2(math.fsum(2 ** (reference - w) for w in trail_weights))
    return effective, len(files), len(trail_weights)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_root", type=Path,
                        help="directory containing the archived CLAASP clustering logs")
    parser.add_argument("--include-round6", action="store_true",
                        help="also print the six-round values from the new archive records")
    args = parser.parse_args()
    root = args.results_root
    for directory, block, rounds, first, last, paper_value in ROWS:
        computed, count, trails = compute_row(root, directory, block, rounds, first, last)
        if round(computed, 3) != paper_value:
            raise ValueError(f"{directory}: {computed:.6f} disagrees with paper value {paper_value}")
        print(f"uBlock-{block}, {rounds} rounds, {first}--{last}: "
              f"{computed:.9f} from {trails} trails in {count} CLAASP bucket logs")
    if args.include_round6:
        for directory, block, rounds, first, last in ROUND6_ROWS:
            computed, count, trails = compute_row(root, directory, block, rounds, first, last)
            print(f"uBlock-{block}, {rounds} rounds, {first}--{last}: "
                  f"{computed:.9f} from {trails} trails in {count} CLAASP bucket logs")


if __name__ == "__main__":
    main()
