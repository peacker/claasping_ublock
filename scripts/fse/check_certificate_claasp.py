"""Cross-check the certificate's round data against CLAASP's uBlock model.

Run from the artifact root with CLAASP develop on PYTHONPATH:

    sage -c 'exec(open("scripts/fse/check_certificate_claasp.py").read())'

The independent standard-Python ``certificate/verify.py`` checks the 768
complete trails and both sets of 65,536 junctions. This script checks that the
S-box and binary linear matrix it uses are exactly those in CLAASP.
"""

from pathlib import Path

from claasp.ciphers.block_ciphers.ublock_single_linear_layer_block_cipher import (
    PL, PR, SBOX, generate_ublock_matrix,
)


root = Path("certificate")
assert root.is_dir(), "run from the artifact root"

sbox = [int(value, 16) for value in (root / "sbox.txt").read_text().split()]
assert sbox == SBOX, "certificate S-box differs from CLAASP"

n_rows = [int(value, 16) for value in (root / "matrix_N.txt").read_text().split()]
assert len(n_rows) == 64
expected = [
    [int(i % 4 == j % 4 and bool(n_rows[i // 4] & (1 << (63 - j // 4))))
     for j in range(256)]
    for i in range(256)
]
claasp_matrix = generate_ublock_matrix(256, 4, 8, 20, PL[1], PR[1])
assert claasp_matrix == [list(column) for column in zip(*expected)], (
    "certificate linear layer differs from CLAASP"
)

print("Certificate S-box and all 65,536 linear-matrix entries match CLAASP.")
