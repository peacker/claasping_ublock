# Two-subset division property (2SDP) of keyless uBlock-256 with the exact linear-layer rule.
#
# The CLAASP 2SDP model (MilpTwoSubsetDivisionPropertyModel, one-hot S-boxes) models the linear layer
# by COPY and XOR, which also admits division trails that are not valid for the linear layer as a
# whole. By Zhang and Rijmen, a transition a -> b through a binary matrix M is valid iff
# wt(a) = wt(b) and the submatrix M[b, a] (rows of b, columns of a) is invertible over GF(2).
# A Gurobi callback checks every round of each candidate trail and, when M[b, a] is singular, adds
# the cut of a dependent set S of its rows (Model 3 of Zhang et al., DCC 2026):
#     sum_{t : c_t = 1} a_t >= sum_{i in S} b_i - (|S| - 1),   c = XOR of the rows S of M,
# and the same for a dependent set T of its columns. Each cut is valid for every round, since all
# rounds have the same linear layer. So a feasible solution is a valid trail and INFEASIBLE means
# that no valid trail exists.
#
# Every trail found is checked again by verify_trail, which uses only the S-box table and the
# matrix computed here, not the MILP.
#
# States are Python ints, bit i of the state (CLAASP order, i = 0 is the most significant bit) is
# (v >> (BS - 1 - i)) & 1, so f"{v:064x}" is the usual hex of the state.
import sage.all  # noqa: F401  (must be imported first under sage -python)
import os
import sys
import time

# CLAASP must be importable; if it is not installed, set UB_REPO to the root of a claasp checkout
REPO = os.getenv("UB_REPO")
if REPO:
    sys.path.insert(0, REPO)

import gurobipy as gp
from gurobipy import GRB
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher_modules.component_analysis_tests import binary_matrix_of_linear_component
from claasp.cipher_modules.models.milp.milp_models.Gurobi.two_subset_division_property import (
    MilpTwoSubsetDivisionPropertyModel,
)

BS = 256
FULL = (1 << BS) - 1


def keyless(rounds):
    return UblockBlockCipher(block_bit_size=BS, key_bit_size=BS, number_of_rounds=int(rounds)).remove_key_schedule(
        keep_round_key_injection=False)


def sbox_inputs(cipher, r):
    """The 256 input bits of the S-box layer of round r, as (component id, bit position) pairs."""
    sboxes = sorted((c for c in cipher.all_components() if c.type == "sbox" and c.id.split("_")[-2] == str(r)),
                    key=lambda c: int(c.id.split("_")[-1]))
    bits = [(link, p) for c in sboxes for link, ps in zip(c.input_id_links, c.input_bit_positions) for p in ps]
    assert len(bits) == BS, f"round {r}: {len(bits)} S-box input bits"
    return bits


# ---------------------------------------------------------------- vectors
def vec(bits):
    v = 0
    for i in bits:
        v |= 1 << (BS - 1 - i)
    return v


def support(v):
    return [i for i in range(BS) if (v >> (BS - 1 - i)) & 1]


def wt(v):
    return bin(v).count("1")


def hexs(v):
    return f"{v:064x}"


def nibble(v, k):
    return (v >> (BS - 4 - 4 * k)) & 0xF


def cube_vec(const_bits):
    """Initial division property of the cube whose constant bits are const_bits."""
    return FULL ^ vec(const_bits)


def unit(j):
    return vec([j])


# ---------------------------------------------------------------- S-box (independent of CLAASP's tables)
SBOX = [int(x) for x in [c for c in keyless(1).all_components() if c.type == "sbox"][0].description]
SINV = [SBOX.index(y) for y in range(16)]


def _coordinate_anf(q):
    """Monomials (4-bit exponents, MSB-first like the S-box input) of output bit q (q = 0 is the MSB)."""
    f = [(SBOX[x] >> (3 - q)) & 1 for x in range(16)]
    for i in range(4):  # Moebius transform
        for x in range(16):
            if x & (1 << i):
                f[x] ^= f[x ^ (1 << i)]
    return {w for w in range(16) if f[w]}


def _product_anf(v):
    prod = {0}
    for q in range(4):
        if (v >> (3 - q)) & 1:
            new = set()
            for m1 in prod:
                for m2 in _coordinate_anf(q):
                    new ^= {m1 | m2}
            prod = new
    return prod


# SDP_VALID[u][v]: u -> v is a valid 2SDP transition (some monomial x^w of prod_{v_q = 1} S_q has w >= u)
SDP_VALID = [[any((w & u) == u for w in _product_anf(v)) for v in range(16)] for u in range(16)]
SDP_MIN = {u: [v for v in range(16) if SDP_VALID[u][v]
               and not any(v2 != v and SDP_VALID[u][v2] and (v2 & v) == v2 for v2 in range(16))]
           for u in range(16)}


# ---------------------------------------------------------------- linear layer
def _matrix_by_evaluation():
    """Columns COL[t] = L(e_t), from the one-round keyless cipher: L(e) = round(S^-1(e))."""
    c1 = keyless(1)

    def sinv_layer(v):
        x = 0
        for k in range(BS // 4):
            x = (x << 4) | SINV[nibble(v, k)]
        return x

    assert int(c1.evaluate([sinv_layer(0)])) == 0, "L(0) != 0"
    return [int(c1.evaluate([sinv_layer(unit(t))])) for t in range(BS)]


def _matrix_by_components():
    """Rows ROW[i] (bitmask over the S-box output bits), by propagating through round 0 of the keyless cipher
    with the same semantics as the MILP model (XOR by position modulo the size, ROTATE, permutation matrix)."""
    c2 = keyless(2)
    val = {}
    for comp in c2.all_components():
        if comp.id.split("_")[-2] != "0":
            continue
        if comp.type == "sbox":
            k = int(comp.id.split("_")[-1]) - 1
            val[comp.id] = [unit(4 * k + q) for q in range(4)]
            continue
        inp =[val[l][p] for l, ps in zip(comp.input_id_links, comp.input_bit_positions) for p in ps]
        size = comp.output_bit_size
        if comp.type == "word_operation" and comp.description[0] == "XOR":
            out = [0] * size
            for idx, x in enumerate(inp):
                out[idx % size] ^= x
        elif comp.type == "word_operation" and comp.description[0] == "ROTATE":
            off = comp.description[1]
            out = [inp[(b - off) % size] for b in range(size)]
        elif comp.type == "permutation":
            mat = binary_matrix_of_linear_component(comp)
            out = [0] * size
            for r in range(size):
                for b in range(size):
                    if mat[r][b]:
                        out[r] ^= inp[b]
        elif comp.type == "intermediate_output":
            out = inp[:size]
        else:
            raise ValueError(f"unexpected component {comp.id} {comp.type}")
        val[comp.id] = out
    return [val[link][p] for link, p in sbox_inputs(c2, 1)]


COL = _matrix_by_evaluation()
ROW = [sum(((COL[t] >> (BS - 1 - i)) & 1) << (BS - 1 - t) for t in range(BS)) for i in range(BS)]
assert ROW == _matrix_by_components(), "the two derivations of the linear layer differ"


def _inverse():
    """M^-1 over GF(2): ROWI[t] (bitmask over output positions i) and COLI[i] (bitmask over input positions t)."""
    from sage.all import GF, matrix
    mi = matrix(GF(2), [[(ROW[i] >> (BS - 1 - t)) & 1 for t in range(BS)] for i in range(BS)]).inverse()
    rowi = [sum(int(mi[t, i]) << (BS - 1 - i) for i in range(BS)) for t in range(BS)]
    coli = [sum(int(mi[t, i]) << (BS - 1 - t) for t in range(BS)) for i in range(BS)]
    return rowi, coli


ROWI, COLI = _inverse()
for _i in range(BS):  # M * M^-1 = I
    assert all(bin(ROW[_i] & COLI[_j]).count("1") % 2 == (_i == _j) for _j in range(BS))


# ---------------------------------------------------------------- Zhang-Rijmen check
def _dependent_set(vectors):
    """Gaussian elimination over GF(2). Returns a bitmask (over positions in `vectors`) of a dependent subset,
    or None if the vectors are independent."""
    basis = []  # (pivot bit, reduced vector, combination mask)
    for idx, v in enumerate(vectors):
        comb = 1 << idx
        for piv, bv, bc in basis:
            if (v >> piv) & 1:
                v ^= bv
                comb ^= bc
        if v == 0:
            return comb
        basis.append((v.bit_length() - 1, v, comb))
    return None


def _pick(positions, mask):
    return [positions[k] for k in range(len(positions)) if (mask >> k) & 1]


def zr_cuts(a, b):
    """[] if a -> b is a valid transition through L; otherwise violated cuts (kind, indices):
    ("row", S) / ("col", T): S rows of M (bits of b) or T columns of M (bits of a) that are dependent in M[b, a];
    ("irow", S) / ("icol", T): S rows of M^-1 (zero bits of a) or T columns of M^-1 (zero bits of b) that are
    dependent in M^-1[a^c, b^c]. By Jacobi's complementary-minor identity (det M = 1 over GF(2)),
    det M[b, a] = det M^-1[a^c, b^c], so the smaller of the two is checked; at high weight the cuts on the
    zero positions are short."""
    if wt(a) != wt(b):
        return [("weight", None)]
    za, zb = FULL ^ a, FULL ^ b
    if wt(za) < wt(a):
        rows, cols = support(za), support(zb)
        dep = _dependent_set([ROWI[t] & zb for t in rows])
        if dep is None:
            return []
        return [("irow", _pick(rows, dep)), ("icol", _pick(cols, _dependent_set([COLI[i] & za for i in cols])))]
    rows, cols = support(b), support(a)
    dep = _dependent_set([ROW[i] & a for i in rows])
    if dep is None:
        return []
    return [("row", _pick(rows, dep)), ("col", _pick(cols, _dependent_set([COL[t] & b for t in cols])))]


def cut_spec(kind, idx):
    """The cut as (a_plus, a_minus, b_plus, b_minus, rhs):
    sum(a[a_plus]) - sum(a[a_minus]) + sum(b[b_plus]) - sum(b[b_minus]) >= rhs."""
    acc = 0
    for k in idx:
        acc ^= {"row": ROW, "col": COL, "irow": ROWI, "icol": COLI}[kind][k]
    sup = support(acc)
    if kind == "row":    # some active column in supp(c) if all rows S are active
        return sup, [], [], list(idx), -(len(idx) - 1)
    if kind == "col":
        return [], list(idx), sup, [], -(len(idx) - 1)
    if kind == "irow":   # some zero output in supp(c') if all inputs S are zero
        return list(idx), [], [], sup, 1 - len(sup)
    return [], sup, list(idx), [], 1 - len(sup)  # icol


def cut_value(spec, a, b):
    ap, am, bp, bm, rhs = spec
    bit = lambda v, i: (v >> (BS - 1 - i)) & 1  # noqa: E731
    return sum(bit(a, t) for t in ap) - sum(bit(a, t) for t in am) + sum(bit(b, i) for i in bp) \
        - sum(bit(b, i) for i in bm), rhs


def zr_valid(a, b):
    """Direct check, used to verify trails: wt(a) = wt(b) and M[b, a] invertible over GF(2)."""
    if wt(a) != wt(b):
        return False
    return _dependent_set([ROW[i] & a for i in support(b)]) is None


def sbox_layer_valid(x, a):
    return all(SDP_VALID[nibble(x, k)][nibble(a, k)] for k in range(BS // 4))


def verify_trail(xs, as_):
    """Independent check of a trail: xs = [x_0, ..., x_R] (S-box layer inputs, x_R = output), as_ = [a_0, ...,
    a_{R-1}] (S-box layer outputs). Returns (ok, message)."""
    if len(xs) != len(as_) + 1:
        return False, "length"
    for r in range(len(as_)):
        if not sbox_layer_valid(xs[r], as_[r]):
            return False, f"round {r}: S-box layer"
        if not zr_valid(as_[r], xs[r + 1]):
            return False, f"round {r}: linear layer (Zhang-Rijmen)"
    return True, "valid"


# ---------------------------------------------------------------- MILP with lazy Zhang-Rijmen cuts
class TrailModel:
    """Keyless R-round 2SDP model (CLAASP, one-hot S-boxes) with free input and output vectors.

    set_input(v) fixes the input division property; the output is either fixed (set_output_exact), a unit
    vector (set_output_unit) or any non-zero vector below h (set_output_below). solve() returns (verdict,
    status, seconds, trail) with verdict "U" (valid trail found, trail = (xs, as_)), "B" (no valid trail),
    "T" (time limit) or "E" (other status). Cuts found are kept in self.pool and added to the model as lazy
    constraints, so later solves on the same model start with them.
    """

    def __init__(self, rounds, threads=5, time_limit=None, seed=None, pool=None, zr=True, log_file=None,
                 zero_matching=False, params=None):
        self.R = int(rounds)
        self.zr = zr
        cipher = keyless(self.R)
        milp = MilpTwoSubsetDivisionPropertyModel(cipher)
        milp._gurobi_params = {"Threads": int(threads)}
        milp.build_generic_model_for_specific_output_bit(0)
        m = milp._model
        milp._remove_output_target_fix(0)
        self._drop_unit_weight_constraint(m)
        m.Params.OutputFlag = 0
        if log_file:
            m.Params.OutputFlag = 1
            m.Params.LogToConsole = 0
            m.Params.LogFile = log_file
        m.Params.Threads = int(threads)
        if time_limit is not None:
            m.Params.TimeLimit = time_limit
        if seed is not None:
            m.Params.Seed = seed
        if zr:
            m.Params.LazyConstraints = 1
        for name, value in (params or {}).items():
            m.setParam(name, value)
        m.setObjective(0, GRB.MINIMIZE)
        self.m = m
        get = m.getVarByName
        self.p = [get(f"plaintext[{i}]") for i in range(BS)]
        self.x = [[get(f"{link}[{p}]") for link, p in sbox_inputs(cipher, r)] for r in range(self.R)]
        self.a = [[get(f"sbox_{r}_{i // 4 + 1}[{i % 4}]") for i in range(BS)] for r in range(self.R)]
        self.y = [get(f"output[{i}]") for i in range(BS)]
        for name, vs in [("plaintext", self.p), ("output", self.y)] + [(f"x{r}", v) for r, v in enumerate(self.x)] \
                + [(f"a{r}", v) for r, v in enumerate(self.a)]:
            assert all(v is not None for v in vs), f"missing variables {name}"
        # the next-state variables of round r: x[r+1], and the output after the last round
        self.b = self.x[1:] + [self.y]
        self.wsum = m.addVar(lb=0, ub=BS, name="output_weight")
        m.addConstr(self.wsum == gp.quicksum(self.y))
        self.isum = m.addVar(lb=0, ub=BS, name="input_weight")
        m.addConstr(self.isum == gp.quicksum(self.p))
        if zero_matching:
            self._add_zero_matching()
        self.pool = pool if pool is not None else {}
        self._in_model = set()
        self.cuts_added_last = 0
        self.n_mipsol = self.n_rejected = 0
        self.cb_time = 0.0
        self._rejected_flag = False
        m.update()
        self._sync_pool()

    @staticmethod
    def _drop_unit_weight_constraint(m):
        """Remove ks == 1 (ks = sum of the output bits) that the library build adds for a unit output."""
        m.update()
        for con in m.getConstrs():
            row = m.getRow(con)
            if row.size() == 1 and con.Sense == "=" and abs(con.RHS - 1.0) < 1e-9 \
                    and not row.getVar(0).VarName.startswith("output") and row.getVar(0).VType == GRB.CONTINUOUS:
                m.remove(con)
                m.update()
                return
        raise RuntimeError("ks == 1 not found")

    # ---- input / output
    def set_input(self, v):
        for i in range(BS):
            self.p[i].LB = self.p[i].UB = (v >> (BS - 1 - i)) & 1
        self.isum.LB, self.isum.UB = 0, BS
        self.m.setObjective(0, GRB.MINIMIZE)

    def set_input_below_maximize(self, H):
        """Free input h <= H, h != 0, with objective: maximise wt(h) (used to grow a hub)."""
        for i in range(BS):
            self.p[i].LB = 0
            self.p[i].UB = (H >> (BS - 1 - i)) & 1
        self.isum.LB, self.isum.UB = 1, BS
        self.m.setObjective(self.isum, GRB.MAXIMIZE)

    def _free_output(self):
        for i in range(BS):
            self.y[i].LB, self.y[i].UB = 0, 1
        self.wsum.LB, self.wsum.UB = 0, BS

    def set_output_exact(self, h):
        self._free_output()
        for i in range(BS):
            self.y[i].LB = self.y[i].UB = (h >> (BS - 1 - i)) & 1

    def set_output_unit(self, j):
        self.set_output_exact(unit(j))

    def set_output_below(self, h):
        """Output any non-zero vector h' <= h (by monotonicity, h' reaches every unit vector that h reaches)."""
        self._free_output()
        for i in range(BS):
            self.y[i].UB = (h >> (BS - 1 - i)) & 1
        self.wsum.LB = 1

    # ---- cuts
    def _add_zero_matching(self):
        """Necessary condition from the inverse side: the zero positions of a and b are matched through the ones
        of M^-1 (a COPY/XOR model of M^-1 on the complements), in every round."""
        m = self.m
        entries = [(t, i) for t in range(BS) for i in support(ROWI[t])]
        for r in range(self.R):
            u = m.addVars(entries, vtype=GRB.BINARY, name=f"zm{r}")
            for t in range(BS):
                m.addConstr(gp.quicksum(u[t, i] for i in support(ROWI[t])) == 1 - self.a[r][t])
            for i in range(BS):
                m.addConstr(gp.quicksum(u[t, i] for t in support(COLI[i])) == 1 - self.b[r][i])

    def _cut_expr(self, spec, r):
        ap, am, bp, bm, rhs = spec
        a, b = self.a[r], self.b[r]
        expr = gp.quicksum(a[t] for t in ap) - gp.quicksum(a[t] for t in am) \
            + gp.quicksum(b[i] for i in bp) - gp.quicksum(b[i] for i in bm)
        return expr, rhs

    def _sync_pool(self):
        new = [key for key in self.pool if key not in self._in_model]
        for key in new:
            spec = cut_spec(*key)
            for r in range(self.R):
                expr, rhs = self._cut_expr(spec, r)
                con = self.m.addConstr(expr >= rhs)
                con.Lazy = 1
            self._in_model.add(key)
        self.m.update()

    def _callback(self, model, where):
        if where != GRB.Callback.MIPSOL:
            return
        t0 = time.time()
        self.n_mipsol += 1
        before = self.cuts_added_last
        self._check_solution(model)
        self.n_rejected += self.cuts_added_last > before or self._rejected_flag
        self._rejected_flag = False
        self.cb_time += time.time() - t0

    def _check_solution(self, model):
        avals = [model.cbGetSolution(self.a[r]) for r in range(self.R)]
        bvals = [model.cbGetSolution(self.b[r]) for r in range(self.R)]
        for r in range(self.R):
            a = vec([i for i in range(BS) if avals[r][i] > 0.5])
            b = vec([i for i in range(BS) if bvals[r][i] > 0.5])
            for kind, idx in zr_cuts(a, b):
                if kind == "weight":
                    raise RuntimeError("COPY/XOR trail with unequal weights")
                key = (kind, tuple(idx))
                spec = cut_spec(*key)
                if key in self.pool:  # already imposed: impose it again for this round only
                    expr, rhs = self._cut_expr(spec, r)
                    model.cbLazy(expr >= rhs)
                    self._rejected_flag = True
                    continue
                self.pool[key] = True
                self.cuts_added_last += 1
                for rr in range(self.R):
                    expr, rhs = self._cut_expr(spec, rr)
                    model.cbLazy(expr >= rhs)

    # ---- solve
    def _classify(self):
        m = self.m
        status = m.Status
        if status == GRB.INF_OR_UNBD:
            m.Params.DualReductions = 0
            m.optimize(self._callback if self.zr else None)
            m.Params.DualReductions = 1
            status = m.Status
        if status == GRB.INFEASIBLE:
            return "B", int(status)
        if m.SolCount > 0:
            return "U", int(status)
        if status == GRB.TIME_LIMIT:
            return "T", int(status)
        return "E", int(status)

    def trail(self):
        xs = [vec([i for i in range(BS) if self.x[r][i].X > 0.5]) for r in range(self.R)]
        xs.append(vec([i for i in range(BS) if self.y[i].X > 0.5]))
        as_ = [vec([i for i in range(BS) if self.a[r][i].X > 0.5]) for r in range(self.R)]
        return xs, as_

    def solve(self, time_limit=None):
        m = self.m
        if time_limit is not None:
            m.Params.TimeLimit = time_limit
        self._sync_pool()
        self.cuts_added_last = 0
        self.n_mipsol = self.n_rejected = 0
        self.cb_time = 0.0
        m.update()
        m.reset()
        t = time.time()
        m.optimize(self._callback if self.zr else None)
        verdict, status = self._classify()
        sec = time.time() - t
        tr = None
        if verdict == "U":
            tr = self.trail()
            if self.zr:
                ok, msg = verify_trail(*tr)
                if not ok:
                    raise RuntimeError(f"trail returned by the model fails the independent check: {msg}")
        self._sync_pool()
        return verdict, status, sec, tr

    def dispose(self):
        self.m.dispose()


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def save_pool(pool, path):
    """Append the cuts of pool that are not yet in the file (one JSON list [kind, indices] per line)."""
    import json
    old = load_pool(path) if os.path.exists(path) else {}
    with open(path, "a") as f:
        for kind, idx in pool:
            if (kind, idx) not in old:
                f.write(json.dumps([kind, list(idx)]) + "\n")


def load_pool(path):
    import json
    pool = {}
    if os.path.exists(path):
        for line in open(path):
            try:
                kind, idx = json.loads(line)
            except ValueError:  # empty or cut-off line (a job stopped while writing)
                continue
            pool[(kind, tuple(idx))] = True
    return pool


def gurobi_params_from_env():
    """Extra Gurobi parameters from UB_GRB, e.g. UB_GRB="NoRelHeurTime=300,MIPFocus=1"."""
    params = {}
    for item in filter(None, os.getenv("UB_GRB", "").split(",")):
        name, value = item.split("=")
        params[name.strip()] = float(value) if "." in value else int(value)
    return params
