"""Checks the division trails behind the proof that uBlock-256 has no integral distinguisher based on the
two-subset division property for 11 or more rounds (Section 3.10 and Appendix C of the paper).

Plain Python 3 (3.6 or later), no other software. Usage: python3 verify.py

What is checked, as in Appendix C.5 of the paper:
  1. every step s -> s' through the S-box layer is valid in each of the 64 nibbles; the table of valid steps
     (Appendix C.1 of the paper) is built here from the S-box in sbox.txt by the Moebius transform;
  2. every step a -> b through the linear layer is a ZR step: wt(a) = wt(b) and the square matrix M[b, a]
     (rows of b, columns of a) is invertible over GF(2), with M = N (x) I_4 and N read from matrix_N.txt;
  3. lengths and end points: P_i has 7 rounds and goes from R_i to a state h'_i <= H; T_j has 4 rounds and goes
     from a state h_j >= H to e_j; Q_m has 3.5 rounds, starts at H, and its last S-box output is e_m.
The junctions h'_i -> (first S-box output of T_j or of Q_m) are also checked directly, for all 2 x 65,536 pairs.
sbox.txt and matrix_N.txt are compared with the S-box and the linear layer as given in the uBlock specification,
and the properties of S and M used in the proofs are checked too: (S1), (S2), M invertible, no zero row in M, and
the four steps of the S-box used to go from r to r + 1 rounds.

States are 64 hexadecimal digits; bit 0 is the leftmost (most significant) bit, and bits 4t, ..., 4t+3 form
nibble t (hex digit t). In trails_*.jsonl, "s" lists the inputs s_0, s_1, ... of the S-box layers and "s_prime"
their outputs s'_0, s'_1, ..., as in the definition of a division trail in the paper.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
N_BITS = 256
FULL = (1 << N_BITS) - 1  # the all-one state


def require(condition, message):
    """An explicit check (not assert, which python -O skips): stops with an error if the condition fails."""
    if not condition:
        sys.exit("CHECK FAILED: " + message)


def read(name):
    """The content of the file `name` in this folder."""
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def bit(i):
    """The state with a one at bit i only, that is, the unit vector e_i."""
    return 1 << (N_BITS - 1 - i)


def nibble(x, t):
    """Nibble t of the state x, as a 4-bit number."""
    return (x >> (N_BITS - 4 - 4 * t)) & 15


def wt(x):
    """The weight of x, that is, its number of ones."""
    return bin(x).count("1")


# ---------------------------------------------------------------- the S-box and its valid steps
SBOX = [int(c, 16) for c in read("sbox.txt").split()]
require(sorted(SBOX) == list(range(16)), "sbox.txt must hold a permutation of 0, ..., 15")


def sbox_table():
    """VALID[u][v] is True when u -> v is valid through S, that is, when S(x)^v contains a monomial x^w with u <= w.
    Nibbles are 4-bit numbers whose most significant bit is x_0 (bit 4t of the state)."""
    valid = [[False] * 16 for _ in range(16)]
    for v in range(16):
        anf = [int(SBOX[x] & v == v) for x in range(16)]  # S(x)^v = 1 exactly when S(x) >= v
        for b in (1, 2, 4, 8):  # Moebius transform: anf[w] becomes the coefficient c_w of x^w
            for x in range(16):
                if x & b:
                    anf[x] ^= anf[x ^ b]
        for u in range(16):
            valid[u][v] = any(anf[w] and w & u == u for w in range(16))
    return valid


VALID = sbox_table()
# u -> v is minimal if no smaller v' is valid for the same u; used only to print the table as in the paper.
MINIMAL = [[VALID[u][v] and not any(w != v and w & v == w and VALID[u][w] for w in range(16)) for v in range(16)]
           for u in range(16)]

# ---------------------------------------------------------------- the linear layer
N_ROWS = [int(row, 16) for row in read("matrix_N.txt").split()]
require(len(N_ROWS) == 64 and all(r < 1 << 64 for r in N_ROWS), "matrix_N.txt must have 64 rows of 16 hex digits")
# Row i of M as a 256-bit integer (column t at bit t from the left): M[4k+q, 4l+p] = N[k, l] if p = q, and 0
# otherwise, where bit l of row k of N, counted from the left, is N[k, l].
M_ROWS = [sum(bit(4 * l + i % 4) for l in range(64) if (N_ROWS[i // 4] >> (63 - l)) & 1) for i in range(N_BITS)]

# ---------------------------------------------------------------- the uBlock specification
# The S-box, PL_256 and PR_256 as given in the specification (Wu, Zhang, Zheng and Li, The block cipher uBlock,
# Journal of Cryptologic Research, 2019), used only to check sbox.txt and matrix_N.txt.
SPEC_SBOX = [0x7, 0x4, 0x9, 0xC, 0xB, 0xA, 0xD, 0x8, 0xF, 0xE, 0x1, 0x6, 0x0, 0x3, 0x2, 0x5]
PL_256 = [2, 7, 8, 13, 3, 6, 9, 12, 1, 4, 15, 10, 14, 11, 5, 0]
PR_256 = [6, 11, 1, 12, 9, 4, 2, 15, 7, 0, 13, 10, 14, 3, 8, 5]


def rotate_words(x, b):
    """x <<<_32 b: each 32-bit word of the 128-bit x rotated to the left by b bits."""
    out = 0
    for w in range(4):
        word = (x >> (96 - 32 * w)) & 0xFFFFFFFF
        out |= (((word << b) | (word >> (32 - b))) & 0xFFFFFFFF) << (96 - 32 * w)
    return out


def permute_bytes(x, p):
    """PL_256 or PR_256 on the 128-bit x: byte i of the output is byte p[i] of the input, byte 0 the leftmost."""
    return sum(((x >> (120 - 8 * p[i])) & 0xFF) << (120 - 8 * i) for i in range(16))


def linear_layer(x):
    """The linear layer L of uBlock-256: the steps of a round after the S-box layer, with X = X_0 || X_1, as in
    Algorithm 1 of the paper."""
    x0, x1 = x >> 128, x & ((1 << 128) - 1)
    x1 ^= x0
    x0 ^= rotate_words(x1, 4)
    x1 ^= rotate_words(x0, 8)
    x0 ^= rotate_words(x1, 8)
    x1 ^= rotate_words(x0, 20)
    x0 ^= x1
    return permute_bytes(x0, PL_256) << 128 | permute_bytes(x1, PR_256)


def rank(vectors):
    """Rank over GF(2) of a list of integers seen as bit vectors (Gaussian elimination)."""
    pivots, r = {}, 0
    for v in vectors:
        while v:
            top = v.bit_length() - 1
            if top not in pivots:
                pivots[top] = v
                r += 1
                break
            v ^= pivots[top]
    return r


# ---------------------------------------------------------------- steps and trails
def sbox_step_ok(s, s_prime):
    """Step through the S-box layer: valid in every nibble."""
    return all(VALID[nibble(s, t)][nibble(s_prime, t)] for t in range(64))


def zr_step_ok(a, b):
    """Step through the linear layer: wt(a) = wt(b) and M[b, a] invertible, that is, the rows of M in supp(b),
    restricted to the columns in supp(a), are linearly independent."""
    return wt(a) == wt(b) and rank([M_ROWS[i] & a for i in range(N_BITS) if b & bit(i)]) == wt(a)


def trail_problem(s, s_prime, rounds, half=False):
    """None if s_0 -> s'_0 -> s_1 -> ... is a valid trail of `rounds` rounds (followed by one more S-box layer
    if half is True), otherwise a description of the first problem."""
    n_sbox = rounds + 1 if half else rounds
    if len(s) != rounds + 1 or len(s_prime) != n_sbox:
        return "wrong length: %d states s and %d states s'" % (len(s), len(s_prime))
    for t in range(n_sbox):
        if not sbox_step_ok(s[t], s_prime[t]):
            return "step s_%d -> s'_%d through the S-box layer is not valid" % (t, t)
        if t < rounds and not zr_step_ok(s_prime[t], s[t + 1]):
            return "step s'_%d -> s_%d through the linear layer is not a ZR step" % (t, t + 1)
    return None


def load(name, key):
    """{index: (states s, states s')} with integer states, one trail for each index 0, ..., 255."""
    trails = {}
    for line in read(name).splitlines():
        if line.strip():
            rec = json.loads(line)
            states = rec["s"] + rec["s_prime"]
            require(all(len(state) == 64 for state in states),
                    "%s, %s = %s: a state is not 64 hex digits" % (name, key, rec[key]))
            trails[rec[key]] = ([int(state, 16) for state in rec["s"]], [int(state, 16) for state in rec["s_prime"]])
    require(sorted(trails) == list(range(N_BITS)), "%s must have one trail for each %s = 0, ..., 255" % (name, key))
    return trails


def main():
    print("Valid steps u -> v of the S-box (rows u in binary, columns v in hex; * valid and minimal, o valid, "
          ". not valid):")
    print("      " + "".join("%x" % v for v in range(16)))
    for u in range(16):
        print("%s  " % format(u, "04b") + "".join("*" if MINIMAL[u][v] else "o" if VALID[u][v] else "."
                                               for v in range(16)))
    print("%d valid steps, %d of them minimal" % (sum(map(sum, VALID)), sum(map(sum, MINIMAL))))
    require(SBOX == SPEC_SBOX, "sbox.txt is not the S-box of uBlock")
    # Column t of M, the image of e_t, must be linear_layer(e_t); L is linear, so this gives L(x) = Mx for all x.
    require(all(linear_layer(bit(t)) == sum(bit(i) for i in range(N_BITS) if M_ROWS[i] & bit(t))
                for t in range(N_BITS)), "matrix_N.txt does not give the linear layer of uBlock-256")
    print("sbox.txt and matrix_N.txt agree with the S-box and the linear layer of the uBlock specification")
    require(VALID[15] == [v == 15 for v in range(16)], "(S1): 1111 -> v must be valid exactly for v = 1111")
    require(not any(VALID[u][0] for u in range(1, 16)), "(S2): u -> 0000 must be valid only for u = 0000")
    require(rank(M_ROWS) == N_BITS, "M is not invertible")
    require(all(M_ROWS), "M has a zero row")
    print("(S1) and (S2) hold; M is invertible and has no zero row")
    steps = [(0b0111, 0b0010), (0b1011, 0b1100), (0b1101, 0b0110), (0b1110, 0b0100)]
    require(all(VALID[u][v] for u, v in steps), "a step used to go from r to r + 1 rounds is not valid")
    print("the steps 0111 -> 0010, 1011 -> 1100, 1101 -> 0110, 1110 -> 0100 (from r to r + 1 rounds) are valid")

    hub = int(read("hub.txt").strip(), 16)
    P = load("trails_P.jsonl", "i")
    T = load("trails_T.jsonl", "j")
    Q = load("trails_Q.jsonl", "m")
    print("hub H of weight %d; %d trails P_i, %d trails T_j, %d trails Q_m" % (wt(hub), len(P), len(T), len(Q)))

    for i in range(N_BITS):
        s, s_prime = P[i]
        problem = trail_problem(s, s_prime, 7)
        require(problem is None, "P_%d: %s" % (i, problem))
        require(s[0] == FULL ^ bit(i), "P_%d does not start at R_%d" % (i, i))
        require(s[-1] & ~hub == 0, "P_%d does not end at a state below H" % i)
    print("(R) 256 trails P_i: valid, 7 rounds, from R_i to a state h'_i <= H")

    for j in range(N_BITS):
        s, s_prime = T[j]
        problem = trail_problem(s, s_prime, 4)
        require(problem is None, "T_%d: %s" % (j, problem))
        require(hub & ~s[0] == 0, "T_%d does not start at a state above H" % j)
        require(s[-1] == bit(j), "T_%d does not end at e_%d" % (j, j))
    print("(T) 256 trails T_j: valid, 4 rounds, from a state h_j >= H to e_j")

    for m in range(N_BITS):
        s, s_prime = Q[m]
        problem = trail_problem(s, s_prime, 3, half=True)
        require(problem is None, "Q_%d: %s" % (m, problem))
        require(s[0] == hub, "Q_%d does not start at H" % m)
        require(s_prime[-1] == bit(m), "the last S-box output of Q_%d is not e_%d" % (m, m))
    print("(Q) 256 trails Q_m: valid, 3.5 rounds, from H to e_m at the output of the last S-box layer")

    # These junctions follow from h'_i <= H <= h_j and Q_m starting at H; they are checked here directly as well.
    for i in range(N_BITS):
        end = P[i][0][-1]  # h'_i
        for j in range(N_BITS):
            require(sbox_step_ok(end, T[j][1][0]), "junction of P_%d and T_%d is not valid" % (i, j))
        for m in range(N_BITS):
            require(sbox_step_ok(end, Q[m][1][0]), "junction of P_%d and Q_%d is not valid" % (i, m))
    print("junctions: 65536 of 65536 for P_i -> T_j and 65536 of 65536 for P_i -> Q_m are valid")

    print("ALL CHECKS PASSED: every R_i reaches every e_j in 11 rounds, and every e_m after the S-box layer "
          "of round 11.")


if __name__ == "__main__":
    main()
