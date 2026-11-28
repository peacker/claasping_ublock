"""Independently verify the 11-round sample division trail in sample_trail_data.json.

Run: python3 verify_sample_trail.py
This verifies one sample, not the 512-trail computational certificate required
for the all-cube theorem in the paper.
"""

import json
from pathlib import Path


def sbox_valid_steps(sbox):
    valid = [[False] * 16 for _ in range(16)]
    for v in range(16):
        coefficients = [int((sbox[x] & v) == v) for x in range(16)]
        for bit in range(4):
            for x in range(16):
                if x & (1 << bit):
                    coefficients[x] ^= coefficients[x ^ (1 << bit)]
        for u in range(16):
            valid[u][v] = any(coefficients[w] and (w & u) == u for w in range(16))
    return valid


def sbox_layer_valid(a, b, valid):
    return all(
        valid[(a >> (4 * t)) & 15][(b >> (4 * t)) & 15]
        for t in range(64)
    )


def rank(rows):
    basis = {}
    for row in rows:
        while row:
            pivot = row.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = row
                break
            row ^= basis[pivot]
    return len(basis)


def zr_valid(a, b, n_rows):
    if a.bit_count() != b.bit_count():
        return False
    restricted_rows = []
    for j in range(256):
        if not (b & (1 << (255 - j))):
            continue
        row_index, bit_in_nibble = divmod(j, 4)
        n = n_rows[row_index]
        row = 0
        for l in range(64):
            if n & (1 << (63 - l)):
                row |= 1 << (255 - (4 * l + bit_in_nibble))
        restricted_rows.append(row & a)
    return rank(restricted_rows) == a.bit_count()


def main():
    path = Path(__file__).with_name("sample_trail_data.json")
    data = json.loads(path.read_text())
    valid = sbox_valid_steps(data["sbox"])
    n_rows = [int(s, 16) for s in data["linear_layer_n_rows"]]
    states = {k: int(v, 16) for k, v in data["sample_11_round_trail"].items()}
    assert len(n_rows) == 64 and len(states) == 23
    assert states["s0"] == ((1 << 256) - 1) ^ (1 << (255 - 6))
    assert states["s11"] == 1 << (255 - 3)
    for r in range(11):
        a, b, c = states[f"s{r}"], states[f"s{r}p"], states[f"s{r+1}"]
        assert sbox_layer_valid(a, b, valid), f"invalid S-box step in round {r+1}"
        assert zr_valid(b, c, n_rows), f"invalid linear step in round {r+1}"
    hub = int("0e770000000000000000000000c760000600ce00070000e00000000000e00e07", 16)
    assert states["s7"] & ~hub == 0
    print("Verified the 11-round sample trail R_6 -> e_3 (22 layer steps).")
    print("The full 512-trail certificate is still required for the theorem.")


if __name__ == "__main__":
    main()
