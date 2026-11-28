"""Scan specified one-fixed-bit cubes with CLAASP's two-subset MILP model.

Example (run with Sage, CLAASP develop, and a Gurobi license):

    sage -c 'import sys; sys.argv=["scan_fixed_bit_integrals.py", "--output", "integral_9r.json"]; exec(open("scripts/fse/scan_fixed_bit_integrals.py").read())'

The default tests all 32 nibble-shifted dimension-127 cubes of nine-round
uBlock-128/256 and their 32 claimed balanced output positions. A ``false``
result means that this model has not proved balance; it does not prove an
unbalanced bit.
"""

import argparse
import json
from pathlib import Path

from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher_modules.models.milp.milp_models.Gurobi.two_subset_division_property import (
    MilpTwoSubsetDivisionPropertyModel,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block", type=int, choices=(128, 256), default=128)
    parser.add_argument("--key", type=int, choices=(128, 256), default=256)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--fixed-bit", type=int, action="append")
    parser.add_argument("--output-bit", type=int, action="append")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    fixed_bits = args.fixed_bit
    if fixed_bits is None:
        fixed_bits = [4 * nibble + 1 for nibble in range(args.block // 4)]
    output_bits = args.output_bit
    if output_bits is None:
        output_bits = [4 * nibble + 3 for nibble in range(args.block // 4)]
    if any(bit < 0 or bit >= args.block for bit in fixed_bits + output_bits):
        parser.error("bit indices must be within the block size")

    cipher = UblockBlockCipher(block_bit_size=args.block, key_bit_size=args.key,
                              number_of_rounds=args.rounds)
    results = []
    for fixed in fixed_bits:
        cube = [f"p{bit}" for bit in range(args.block) if bit != fixed]
        model = MilpTwoSubsetDivisionPropertyModel(cipher)
        verdicts = model.is_balanced_over_cube_scan(output_bits, cube,
                                                     independent_round_keys=True)
        results.append({"fixed_bit": fixed, "balanced_by_model": verdicts})
        print(f"fixed bit {fixed}: {sum(verdicts.values())}/{len(verdicts)} proved balanced", flush=True)

    args.output.write_text(json.dumps({
        "cipher": cipher.id,
        "rounds": args.rounds,
        "block_bits": args.block,
        "key_bits": args.key,
        "key_model": "independent round keys (sound for fixed master keys)",
        "bit_numbering": "MSB first",
        "results": results,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
