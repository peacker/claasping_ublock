# A lean 2SDP model of keyless uBlock-256, written from the S-box table and the matrix M (not from CLAASP's
# component circuit), with the same exact linear-layer rule as ub_zr.TrailModel.
#
# Per round r: S-box layer x_r -> a_r by one-hot selectors over the minimal 2SDP transitions of each nibble
# (minimal transitions are enough for reachability: by monotonicity a trail through a non-minimal transition
# gives one through the minimal one below it); linear layer a_r -> x_{r+1} by
#   - a matching of the ones through the ones of M (sum over i of m[i, t] = a_t, sum over t of m[i, t] = x_i),
#     necessary since det M[b, a] = 1 needs a perfect matching (odd permanent), and
#   - optionally a matching of the zeros through the ones of M^-1 (det M^-1[a^c, b^c] = det M[b, a]),
# plus the lazy Zhang-Rijmen cuts of ub_zr (callback). So every valid trail is feasible here, and every
# feasible solution that the callback accepts is a valid trail; each returned trail is also checked by
# ub_zr.verify_trail. Same interface as ub_zr.TrailModel.
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gurobipy as gp  # noqa: E402
from gurobipy import GRB  # noqa: E402
from ub_zr import BS, COLI, ROW, ROWI, SDP_MIN, COL, cut_spec, support, unit, vec, verify_trail, zr_cuts  # noqa: E402

PAIRS = [(u, v) for u in range(16) for v in SDP_MIN[u]]  # 42 minimal transitions (0 -> 0 included)


def _blocks():
    """The 16 blocks of M: (output positions, input positions) of each connected component."""
    parent = list(range(2 * BS))

    def find(u):
        while parent[u] != u:
            parent[u] = parent[parent[u]]
            u = parent[u]
        return u

    for i in range(BS):
        for t in support(ROW[i]):
            parent[find(i)] = find(BS + t)
    comp = {}
    for u in range(2 * BS):
        comp.setdefault(find(u), []).append(u)
    return [([u for u in c if u < BS], [u - BS for u in c if u >= BS]) for c in comp.values()]


BLOCKS = _blocks()


def static_cut_keys(max_size):
    """Every cut (kind, S) with 2 <= |S| <= max_size and S inside one block: rows/columns of M, and rows/columns
    of M^-1 (rows of M^-1 are input positions, columns are output positions). Every such S gives a valid cut."""
    from itertools import combinations
    keys = []
    for outs, ins in BLOCKS:
        for kind, idxs in (("row", outs), ("col", ins), ("irow", ins), ("icol", outs)):
            for k in range(2, max_size + 1):
                keys += [(kind, tuple(sorted(S))) for S in combinations(sorted(idxs), k)]
    return keys


class LeanModel:

    def __init__(self, rounds, threads=4, time_limit=None, pool=None, ones_matching=True, zero_matching=True,
                 params=None, log_file=None, static_cut_size=0, pool_lazy=1):
        self.R = int(rounds)
        m = gp.Model()
        m.Params.OutputFlag = 0
        if log_file:
            m.Params.OutputFlag = 1
            m.Params.LogToConsole = 0
            m.Params.LogFile = log_file
        m.Params.Threads = int(threads)
        m.Params.LazyConstraints = 1
        if time_limit is not None:
            m.Params.TimeLimit = time_limit
        for name, value in (params or {}).items():
            m.setParam(name, value)
        R = self.R
        self.x = [[m.addVar(vtype=GRB.BINARY, name=f"x{r}[{i}]") for i in range(BS)] for r in range(R + 1)]
        self.a = [[m.addVar(vtype=GRB.BINARY, name=f"a{r}[{i}]") for i in range(BS)] for r in range(R)]
        for r in range(R):
            for k in range(BS // 4):
                sel = m.addVars(len(PAIRS), vtype=GRB.BINARY, name=f"s{r}_{k}")
                m.addConstr(sel.sum() == 1)
                for q in range(4):
                    m.addConstr(self.x[r][4 * k + q] == gp.quicksum(sel[n] for n, (u, v) in enumerate(PAIRS)
                                                                    if (u >> (3 - q)) & 1))
                    m.addConstr(self.a[r][4 * k + q] == gp.quicksum(sel[n] for n, (u, v) in enumerate(PAIRS)
                                                                    if (v >> (3 - q)) & 1))
            a, b = self.a[r], self.x[r + 1]
            if ones_matching:
                ent = [(i, t) for i in range(BS) for t in support(ROW[i])]
                mm = m.addVars(ent, vtype=GRB.BINARY, name=f"m{r}")
                for t in range(BS):
                    m.addConstr(gp.quicksum(mm[i, t] for i in support(COL[t])) == a[t])
                for i in range(BS):
                    m.addConstr(gp.quicksum(mm[i, t] for t in support(ROW[i])) == b[i])
            if zero_matching:
                ent = [(t, i) for t in range(BS) for i in support(ROWI[t])]
                zz = m.addVars(ent, vtype=GRB.BINARY, name=f"z{r}")
                for t in range(BS):
                    m.addConstr(gp.quicksum(zz[t, i] for i in support(ROWI[t])) == 1 - a[t])
                for i in range(BS):
                    m.addConstr(gp.quicksum(zz[t, i] for t in support(COLI[i])) == 1 - b[i])
            m.addConstr(gp.quicksum(a) == gp.quicksum(b))
        self.p, self.y = self.x[0], self.x[R]
        self.b = self.x[1:]
        self.wsum = m.addVar(lb=0, ub=BS, name="output_weight")
        m.addConstr(self.wsum == gp.quicksum(self.y))
        self.isum = m.addVar(lb=0, ub=BS, name="input_weight")
        m.addConstr(self.isum == gp.quicksum(self.p))
        m.setObjective(0, GRB.MINIMIZE)
        self.m = m
        self.pool_lazy = int(pool_lazy)  # Lazy attribute of pool cuts: 0 = ordinary constraint, seen by the LP
        for key in static_cut_keys(static_cut_size):
            spec = cut_spec(*key)
            for r in range(R):
                expr, rhs = self._cut_expr(spec, r)
                m.addConstr(expr >= rhs)
        self.pool = pool if pool is not None else {}
        self._in_model = set()
        self.cuts_added_last = 0
        self.n_mipsol = self.n_rejected = 0
        self.cb_time = 0.0
        m.update()
        self._sync_pool()

    # ---- input / output (as in ub_zr.TrailModel)
    def set_input(self, v):
        for i in range(BS):
            self.p[i].LB = self.p[i].UB = (v >> (BS - 1 - i)) & 1
        self.isum.LB, self.isum.UB = 0, BS
        self.m.setObjective(0, GRB.MINIMIZE)

    def set_input_below_maximize(self, H):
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
        self._free_output()
        for i in range(BS):
            self.y[i].UB = (h >> (BS - 1 - i)) & 1
        self.wsum.LB = 1

    def fix_first_sbox_output(self, k, v=None):
        """Fix the output of S-box k in round 0 to v (4 bits, MSB first), or free it again (v = None)."""
        for q in range(4):
            bit = None if v is None else (v >> (3 - q)) & 1
            self.a[0][4 * k + q].LB, self.a[0][4 * k + q].UB = (0, 1) if v is None else (bit, bit)

    # ---- cuts
    def _cut_expr(self, spec, r):
        ap, am, bp, bm, rhs = spec
        a, b = self.a[r], self.b[r]
        return gp.quicksum(a[t] for t in ap) - gp.quicksum(a[t] for t in am) \
            + gp.quicksum(b[i] for i in bp) - gp.quicksum(b[i] for i in bm), rhs

    def _sync_pool(self):
        for key in [k for k in self.pool if k not in self._in_model]:
            spec = cut_spec(*key)
            for r in range(self.R):
                expr, rhs = self._cut_expr(spec, r)
                con = self.m.addConstr(expr >= rhs)
                if self.pool_lazy:
                    con.Lazy = self.pool_lazy
            self._in_model.add(key)
        self.m.update()

    def _callback(self, model, where):
        if where != GRB.Callback.MIPSOL:
            return
        t0 = time.time()
        self.n_mipsol += 1
        rejected = False
        avals = [model.cbGetSolution(self.a[r]) for r in range(self.R)]
        bvals = [model.cbGetSolution(self.b[r]) for r in range(self.R)]
        for r in range(self.R):
            a = vec([i for i in range(BS) if avals[r][i] > 0.5])
            b = vec([i for i in range(BS) if bvals[r][i] > 0.5])
            for kind, idx in zr_cuts(a, b):
                if kind == "weight":
                    raise RuntimeError("matching gave unequal weights")
                rejected = True
                key = (kind, tuple(idx))
                spec = cut_spec(*key)
                if key in self.pool:
                    expr, rhs = self._cut_expr(spec, r)
                    model.cbLazy(expr >= rhs)
                    continue
                self.pool[key] = True
                self.cuts_added_last += 1
                for rr in range(self.R):
                    expr, rhs = self._cut_expr(spec, rr)
                    model.cbLazy(expr >= rhs)
        self.n_rejected += rejected
        self.cb_time += time.time() - t0

    # ---- solve
    def trail(self):
        xs = [vec([i for i in range(BS) if self.x[r][i].X > 0.5]) for r in range(self.R + 1)]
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
        m.reset()
        t = time.time()
        m.optimize(self._callback)
        status = m.Status
        if status == GRB.INF_OR_UNBD:
            m.Params.DualReductions = 0
            m.optimize(self._callback)
            m.Params.DualReductions = 1
            status = m.Status
        sec = time.time() - t
        if status == GRB.INFEASIBLE:
            verdict = "B"
        elif m.SolCount > 0:
            verdict = "U"
        elif status == GRB.TIME_LIMIT:
            verdict = "T"
        else:
            verdict = "E"
        tr = None
        if verdict == "U":
            tr = self.trail()
            ok, msg = verify_trail(*tr)
            if not ok:
                raise RuntimeError(f"trail returned by the lean model fails the independent check: {msg}")
        self._sync_pool()
        return verdict, int(status), sec, tr

    def dispose(self):
        self.m.dispose()
