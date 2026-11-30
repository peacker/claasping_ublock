import argparse
import importlib
import inspect
import itertools
import json
import multiprocessing
import multiprocessing.connection
import os
import pkgutil
import sys
import time
import traceback
from collections import Counter, defaultdict


def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--claasp", default=os.getcwd(), help="claasp repo folder (default: current one)")
    parser.add_argument("--cipher", required=True, help="class name, e.g. UblockBlockCipher")
    parser.add_argument("--cipher-args", default="{}", help="constructor arguments in JSON (besides number_of_rounds)")
    parser.add_argument("--rounds", type=int, required=True)
    parser.add_argument("--differential", nargs=2, metavar=("DELTA_IN", "DELTA_OUT"), default=None)
    parser.add_argument("--weight", type=int, default=None)
    parser.add_argument("--min-weight", type=int, default=0, metavar="W",
                        help="step 0: floor for the weight of the differentials listed by --list-differentials. "
                             "Useful where the minimum weight is 0 or 1: those differentials hold with probability "
                             "1 or 1/2, so the verdict concerns an almost deterministic object and says little "
                             "about the cipher. This does not mean dependence is impossible at those weights -- "
                             "2-round uBlock depends on differentials of weight 0 and 1 -- but it is a trivial "
                             "differential")
    parser.add_argument("--jobs", type=int, default=16, help="parallel processes = max cores used")
    parser.add_argument("--extra", type=int, default=6, help="step 2: trails of the characteristic with weight W..W+extra")
    parser.add_argument("--below", type=int, default=0,
                        help="step 2: starts from W-below instead of W. Needed where the differential weight "
                             "overestimates (in uBlock, dependent ANDs give trails of weight W-2)")
    parser.add_argument("--count-extra", type=int, default=10, help="step 3: characteristics with weight W..W+count_extra")
    parser.add_argument("--diff-extra", type=int, default=2, help="step 4: characteristics with weight <= W+diff_extra (-1 = no)")
    parser.add_argument("--char-extra", type=int, default=4, help="step 4: trails with weight c..c+char_extra")
    parser.add_argument("--max-sbox-bits", type=int, default=4)
    parser.add_argument("--max-trails-per-weight", type=int, default=None,
                        help="caps how many quasidifferential trails are enumerated per weight in a "
                             "'trails'/'other' job (passed straight to estimate_fixed_key_probability). "
                             "Without a cap the enumeration keeps every trail found plus a growing SMT "
                             "blocking clause per trail, with no upper bound -- for weights with very many "
                             "active S-boxes this is what OOM-kills the job (confirmed: it still OOMs even "
                             "running completely alone, with no other job competing for RAM). Once the cap "
                             "is hit the job stops and is marked 'truncated', same as a timeout -- the tool "
                             "already warns if the series hasn't converged yet. Try e.g. 200000 first and "
                             "tune down if it still OOMs.")
    parser.add_argument("--timeout-per-weight", type=int, default=None,
                        help="caps wall-clock seconds spent enumerating trails per weight in a "
                             "'trails'/'other' job, same truncation behaviour as --max-trails-per-weight")
    parser.add_argument("--sat-solver", default="CADICAL_EXT")
    parser.add_argument("--output", default=None, help="results JSON file")
    parser.add_argument("--resume", action="store_true",
                        help="if --output already exists, keep its successful jobs (characteristic, trails, "
                             "counts, other-characteristics) and only (re)submit the ones missing or that "
                             "previously errored (e.g. killed for OOM), instead of starting from scratch")
    parser.add_argument("--boundary-last-only", action="store_true",
                        help="fix the mask only on cipher_output, as before boundary masks were introduced")
    parser.add_argument("--check-only", action="store_true", help="only runs the initial checks and exits")
    parser.add_argument("--independent-round-keys", action="store_true",
                        help="removes the key schedule: every key bit read by the data path becomes a free "
                             "variable (the key model used in the ARX literature). With the real key schedule, "
                             "masks have to climb back up the schedule and the corrections end up at weights out "
                             "of reach: see local/quasidiff_validazione.md")
    parser.add_argument("--list-differentials", type=int, default=None, metavar="N",
                        help="lists N distinct differentials (different endpoints) in order of the characteristic's "
                             "minimum weight, one line 'DELTA_IN DELTA_OUT WEIGHT' each, and exits")
    parser.add_argument("--key-difference", default=None,
                        help="key difference (hexadecimal) to fix in place of zero, to verify related-key "
                             "characteristics (same option as quasidiff_verify_paper.py). Without this, the "
                             "key difference stays 0 (single-key case, behavior unchanged).")
    return parser.parse_args()


ARGS = parse_arguments()
sys.path.insert(0, os.path.abspath(ARGS.claasp))

import claasp.ciphers.block_ciphers as block_ciphers
import claasp.ciphers.hash_functions as hash_functions
import claasp.ciphers.permutations as permutations
try:
    import sage.all
except ImportError:
    pass

from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import (
    SmtXorQuasidifferentialModel,
)
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT

SUPPORTED_TYPES = {"cipher_output", "constant", "intermediate_output", "linear_layer", "mix_column", "permutation", "sbox",
                   "word_operation"}
SUPPORTED_OPERATIONS = {"AND", "MODADD", "MODSUB", "NOT", "OR", "ROTATE", "SHIFT", "XOR"}
MAX_KEY_BITS = 20
START = time.time()
DELTA_IN = DELTA_OUT = WEIGHT = None


def log(message):
    print(f"[{time.time() - START:9.0f}s] {message}", flush=True)


FAMILIES = (("block_ciphers", block_ciphers), ("permutations", permutations), ("hash_functions", hash_functions))


def find_cipher_class(name):
    for family, package in FAMILIES:
        for info in pkgutil.iter_modules(package.__path__):
            try:
                module = importlib.import_module(f"claasp.ciphers.{family}.{info.name}")
            except Exception:
                continue
            candidate = getattr(module, name, None)
            if inspect.isclass(candidate):
                return candidate
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, here)
    for info in pkgutil.iter_modules([here]):
        path = os.path.join(here, info.name + ".py")
        try:
            if f"class {name}" not in open(path).read():
                continue
            module = importlib.import_module(info.name)
        except Exception:
            continue
        candidate = getattr(module, name, None)
        if inspect.isclass(candidate):
            return candidate
    sys.exit(f"{name} not found in claasp.ciphers.{{block_ciphers,permutations,hash_functions}} nor in {here}")


CIPHER_CLASS = find_cipher_class(ARGS.cipher)
CIPHER_ARGS = json.loads(ARGS.cipher_args)
_CIPHER = CIPHER_CLASS(number_of_rounds=ARGS.rounds, **CIPHER_ARGS)
if ARGS.independent_round_keys and INPUT_KEY not in _CIPHER.inputs:
    print(f"{_CIPHER.id}: primitive without a key, --independent-round-keys ignored")
elif ARGS.independent_round_keys:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from independent_round_keys import check_equivalence, independent_round_keys

    _ORIGINAL = _CIPHER
    _CIPHER = independent_round_keys(_ORIGINAL)
    if not check_equivalence(_ORIGINAL, _CIPHER):
        sys.exit(f"{_ORIGINAL.id}: the independent-keys variant does NOT encrypt like the original, analysis aborted")


def cipher():
    return _CIPHER


def all_components(c):
    return c.get_all_components() if hasattr(c, "get_all_components") else c.all_components()


def all_components_ids(c):
    return c.get_all_components_ids() if hasattr(c, "get_all_components_ids") else c.all_components_ids()


BLOCK = cipher().inputs_bit_size[cipher().inputs.index(INPUT_PLAINTEXT)] if INPUT_PLAINTEXT in cipher().inputs else None
KEY = cipher().inputs_bit_size[cipher().inputs.index(INPUT_KEY)] if INPUT_KEY in cipher().inputs else None
OUT = cipher().output_bit_size


def output_id():
    return next(cid for cid in all_components_ids(cipher()) if cid.startswith("cipher_output"))


def bit_size(component_id):
    if component_id in cipher().inputs:
        return cipher().inputs_bit_size[cipher().inputs.index(component_id)]
    return cipher().component_from_id(component_id).output_bit_size


def hexw(value, bits):
    return f"{value:#0{(bits + 3) // 4 + 2}x}"


def quasidifferential_magnitudes(table, n_in, n_out):
    size_in, size_out = 1 << n_in, 1 << n_out
    parity = [bin(i).count("1") & 1 for i in range(max(size_in, size_out))]
    magnitudes = set()
    for a in range(size_in):
        by_difference = defaultdict(list)
        for x in range(size_in):
            by_difference[table[x] ^ table[x ^ a]].append(x)
        for xs in by_difference.values():
            if len(xs) <= 4:
                magnitudes.update(value for value in (len(xs), len(xs) - 2) if value > 0)
                continue
            for u in range(size_in):
                for v in range(size_out):
                    total = sum(-1 if parity[u & x] ^ parity[v & table[x]] else 1 for x in xs)
                    if total:
                        magnitudes.add(abs(total))
    return magnitudes


def check_cipher():
    problems = []
    others = sorted(set(cipher().inputs) - {INPUT_PLAINTEXT, INPUT_KEY})
    if BLOCK is None or others:
        problems.append(f"unsupported inputs: need plaintext and at most key, found {cipher().inputs}")
    unsupported = sorted({
        c.type if c.type != "word_operation" else c.description[0]
        for c in all_components(cipher())
        if c.type not in SUPPORTED_TYPES or (c.type == "word_operation" and c.description[0] not in SUPPORTED_OPERATIONS)
    })
    if unsupported:
        problems.append(f"components not supported by the quasidifferential model: {unsupported}")
    seen = {}
    for component in all_components(cipher()):
        if component.type != "sbox":
            continue
        n_in = len(sum(component.input_bit_positions, []))
        n_out = component.output_bit_size
        key = (tuple(component.description), n_in, n_out)
        if key in seen:
            continue
        if n_in > ARGS.max_sbox_bits:
            problems.append(f"sbox {component.id} at {n_in} bits (> --max-sbox-bits {ARGS.max_sbox_bits})")
            seen[key] = False
            continue
        magnitudes = quasidifferential_magnitudes(list(component.description), n_in, n_out)
        powers = all(m & (m - 1) == 0 for m in magnitudes)
        seen[key] = powers
        if not powers:
            problems.append(f"sbox {component.id}: quasidifferential coefficients not powers of 2 {sorted(magnitudes)} "
                            "(non-integer weights, integer-weight enumeration would lose them)")
    return problems, len(seen)


def zero_key():
    if not KEY:
        return []
    key_difference = int(ARGS.key_difference, 16) if ARGS.key_difference else 0
    return [set_fixed_variables(INPUT_KEY, "equal", range(KEY), integer_to_bit_list(key_difference, KEY, "big"))]


def endpoint_values(delta_in, delta_out):
    return [
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(BLOCK), integer_to_bit_list(delta_in, BLOCK, "big")),
        set_fixed_variables(output_id(), "equal", range(OUT), integer_to_bit_list(delta_out, OUT, "big")),
    ] + zero_key()


def at_least(model, weight):
    hw = [v for v in model._variables_list if v.startswith("hw_")]
    if weight > len(hw):
        return False
    if weight == len(hw):
        model._model_constraints.extend(hw)
    elif weight > 0:
        model._sequential_counter_greater_or_equal(weight, "dummy_hw_1")
    return True


def job_characteristics(weight, limit):
    model = SatXorDifferentialModel(cipher())
    model.build_xor_differential_trail_model(weight=weight, fixed_variables=endpoint_values(DELTA_IN, DELTA_OUT))
    if model._counter == model._sequential_counter and not at_least(model, weight):
        return [], True
    found = []
    while limit is None or len(found) < limit:
        solution = model.solve("xor_differential", solver_name=ARGS.sat_solver)
        if solution["total_weight"] is None:
            return found, True
        found.append({"components_values": {k: {"value": v["value"]} for k, v in solution["components_values"].items()}})
        model._model_constraints.append(model._constraints_to_negate_solution(solution))
    return found, False


def dead_output_masks():
    read_positions = {}
    for component in all_components(cipher()):
        for input_id, positions in zip(component.input_id_links, component.input_bit_positions):
            read_positions.setdefault(input_id, set()).update(positions)
    masks = []
    for component in all_components(cipher()):
        if component.type in ("cipher_output", "intermediate_output"):
            continue
        unread = [p for p in range(component.output_bit_size) if p not in read_positions.get(component.id, set())]
        if unread:
            masks.append({"component_id": component.id, "bit_positions": unread, "bit_values": [0] * len(unread)})
    return masks


def boundary_output_masks():
    if ARGS.boundary_last_only:
        return [{"component_id": output_id(), "bit_positions": range(OUT), "bit_values": [0] * OUT}]
    state_outputs = [c.id for c in all_components(cipher())
                     if c.type in ("intermediate_output", "cipher_output") and c.output_bit_size == OUT]
    last_round = int(state_outputs[-1].split("_")[-2])
    return [{"component_id": i, "bit_positions": range(OUT), "bit_values": [0] * OUT}
            for i in state_outputs if int(i.split("_")[-2]) == last_round]


def job_trails(characteristic, min_weight, max_weight):
    fixed_values = zero_key()
    for component_id, entry in characteristic["components_values"].items():
        if component_id == INPUT_KEY:
            continue
        size = bit_size(component_id)
        fixed_values.append(
            set_fixed_variables(component_id, "equal", range(size), integer_to_bit_list(int(entry["value"], 16), size, "big"))
        )
    fixed_masks = [
        {"component_id": INPUT_PLAINTEXT, "bit_positions": range(BLOCK), "bit_values": [0] * BLOCK},
    ] + boundary_output_masks() + dead_output_masks()
    enumeration = SmtXorQuasidifferentialModel(cipher()).estimate_fixed_key_probability(
        max_weight=max_weight,
        min_weight=min_weight,
        fixed_values=fixed_values,
        fixed_masks=fixed_masks,
        key=0,
        max_trails_per_weight=ARGS.max_trails_per_weight,
        timeout_per_weight=ARGS.timeout_per_weight,
    )
    trails = [{"sign": t["sign"], "weight": int(t["weight"]), "key_mask": hex(t["key_mask"])} for t in enumeration["trails"]]
    return trails, enumeration["truncated"]


def run_job(kind, arguments):
    started = time.time()
    try:
        result = {"search": job_characteristics, "trails": job_trails}[kind](*arguments)
        return {"ok": True, "result": result, "seconds": time.time() - started}
    except Exception:
        return {"ok": False, "error": traceback.format_exc(), "seconds": time.time() - started}


def _child(connection, kind, arguments):
    connection.send(run_job(kind, arguments))
    connection.close()


class Scheduler:
    def __init__(self, jobs):
        self.jobs = jobs
        self.queue = []
        self.running = {}
        self.context = multiprocessing.get_context("fork")

    def submit(self, kind, arguments, tag):
        self.queue.append((kind, arguments, tag))

    def __bool__(self):
        return bool(self.queue or self.running)

    def next_finished(self):
        while self.queue and len(self.running) < self.jobs:
            kind, arguments, tag = self.queue.pop(0)
            parent, child = self.context.Pipe(duplex=False)
            process = self.context.Process(target=_child, args=(child, kind, arguments), daemon=True)
            process.start()
            child.close()
            self.running[parent] = (process, tag)
        connection = multiprocessing.connection.wait(list(self.running))[0]
        process, tag = self.running.pop(connection)
        try:
            outcome = connection.recv()
        except EOFError:
            process.join()
            outcome = {"ok": False, "error": f"process terminated with no result (exitcode {process.exitcode}; "
                                             "-9 = killed, usually for memory)", "seconds": 0}
        connection.close()
        process.join()
        return tag, outcome


def mask_basis(trails):
    basis = []
    for mask in sorted({trail["key_mask"] for trail in trails} - {0}, reverse=True):
        residue = mask
        for vector in basis:
            residue = min(residue, residue ^ vector)
        if residue:
            basis.append(residue)
            basis.sort(reverse=True)
    coordinates = {}
    for mask in {trail["key_mask"] for trail in trails}:
        residue, digits = mask, []
        for vector in basis:
            digit = 1 if (residue ^ vector) < residue else 0
            digits.append(digit)
            if digit:
                residue ^= vector
        coordinates[mask] = digits
    return basis, coordinates


def key_dependence(trails):
    trails = [dict(t, key_mask=int(t["key_mask"], 16)) for t in trails]
    max_weight = max(t["weight"] for t in trails)
    involved = 0
    for trail in trails:
        involved |= trail["key_mask"]
    positions = [p for p in range(KEY) if (involved >> p) & 1] if KEY else []
    result = {
        "key_bits_claasp_index": sorted(KEY - 1 - p for p in positions) if KEY else [],
        "average_times_2^max_weight": sum(t["sign"] * 2 ** (max_weight - t["weight"]) for t in trails if not t["key_mask"]),
        "max_weight": max_weight,
    }
    basis, coordinates = mask_basis(trails)
    if len(basis) > MAX_KEY_BITS:
        result["distribution"] = f"not computed: rank {len(basis)} > {MAX_KEY_BITS}"
        return result
    distribution = Counter()
    for parities in itertools.product((0, 1), repeat=len(basis)):
        distribution[
            sum(t["sign"] * 2 ** (max_weight - t["weight"])
                * (-1) ** (sum(c * b for c, b in zip(coordinates[t["key_mask"]], parities)) & 1)
                for t in trails)
        ] += 1
    total = 2 ** len(basis)
    result["distribution"] = [
        {"p_times_2^max_weight": scaled, "fraction_of_keys": count / total} for scaled, count in sorted(distribution.items())
    ]
    result["key_dependent"] = len(distribution) > 1
    return result


def describe(dependence, label):
    if not KEY:
        scaled, max_weight = dependence["average_times_2^max_weight"], dependence["max_weight"]
        estimate = 2 ** (max_weight - WEIGHT)
        direction = "=" if abs(scaled - estimate) < 1e-9 else ">" if scaled > estimate else "<"
        return (f"{label}: true probability {scaled}*2^-{max_weight} {direction} trail estimate "
                f"{estimate}*2^-{max_weight} (2^-{WEIGHT})")
    if not dependence["key_bits_claasp_index"]:
        return (f"{label}: no key dependence found "
                f"(no trail with a key mask within the enumerated weights)")
    if isinstance(dependence["distribution"], str):
        return f"{label}: {len(dependence['key_bits_claasp_index'])} key bits involved, {dependence['distribution']}"
    values = ", ".join(
        f"{d['p_times_2^max_weight']}*2^-{dependence['max_weight']} for {d['fraction_of_keys']:.2%} of the keys"
        for d in dependence["distribution"]
    )
    verdict = "DEPENDS on the key" if dependence["key_dependent"] else "does not depend on the key (trails cancel out)"
    return f"{label}: {verdict}; bits {dependence['key_bits_claasp_index']}; {values}"


def same_characteristic(a, b):
    keys = set(a["components_values"]) - {INPUT_KEY}
    return all(int(a["components_values"][k]["value"], 16) == int(b["components_values"][k]["value"], 16) for k in keys)


def nonlinear_active(characteristic):
    components = {c.id: c for c in all_components(cipher())}
    count = 0
    for cid, value in characteristic["components_values"].items():
        component = components.get(cid)
        if component is None or not int(value["value"], 16):
            continue
        if component.type == "sbox" or (component.type == "word_operation" and component.description[0] in
                                        ("AND", "OR", "MODADD", "MODSUB")):
            count += 1
    return count


def lowest_weight(fixed_values):
    solution = SatXorDifferentialModel(cipher()).find_lowest_weight_xor_differential_trail(
        fixed_values=fixed_values, solver_name=ARGS.sat_solver
    )
    weight = solution["total_weight"]
    if weight is None:
        sys.exit("no characteristic found")
    if abs(weight - round(weight)) > 1e-9:
        sys.exit(f"non-integer minimum weight ({weight}): unsupported case")
    return solution, int(round(weight))


def list_differentials(count):
    fixed = [set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(BLOCK), [0] * BLOCK)] + zero_key()
    _, weight = lowest_weight(fixed)
    weight = max(weight, ARGS.min_weight)
    found, exclusions = [], []
    limit = BLOCK * max(1, ARGS.rounds)
    while len(found) < count and weight <= limit:
        model = SatXorDifferentialModel(cipher())
        model.build_xor_differential_trail_model(weight=weight, fixed_variables=fixed)
        if model._counter == model._sequential_counter and not at_least(model, weight):
            break
        model._model_constraints.extend(exclusions)
        while len(found) < count:
            solution = model.solve("xor_differential", solver_name=ARGS.sat_solver)
            if solution["total_weight"] is None:
                break
            values = solution["components_values"]
            delta_in, delta_out = int(values[INPUT_PLAINTEXT]["value"], 16), int(values[output_id()]["value"], 16)
            found.append((delta_in, delta_out, weight))
            print(hexw(delta_in, BLOCK), hexw(delta_out, OUT), weight, flush=True)
            literals = []
            for component_id, value, bits in ((INPUT_PLAINTEXT, delta_in, BLOCK), (output_id(), delta_out, OUT)):
                literals += [f"{'-' * (value >> (bits - 1 - i) & 1)}{component_id}_{i}" for i in range(bits)]
            exclusions.append(" ".join(literals))
            model._model_constraints.append(exclusions[-1])
        weight += 1
    if not found:
        print(f"no differential found: starting weight {weight}, limit {limit}", flush=True)
    return found


def main():
    global DELTA_IN, DELTA_OUT, WEIGHT
    problems, distinct_sboxes = check_cipher()
    header = (f"{cipher().id}  ({ARGS.cipher} {CIPHER_ARGS}, {ARGS.rounds} rounds, block {BLOCK}, key {KEY}, "
              f"{distinct_sboxes} distinct sboxes)")
    if problems:
        print(header)
        for problem in problems:
            print("  NOT SUPPORTED:", problem)
        sys.exit(2)
    if ARGS.check_only:
        print(header, " -> OK")
        return
    if ARGS.list_differentials:
        list_differentials(ARGS.list_differentials)
        return

    started = time.time()
    if ARGS.differential is None:
        solution, WEIGHT = lowest_weight([
            set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(BLOCK), [0] * BLOCK),
        ] + zero_key())
        values = solution["components_values"]
        DELTA_IN, DELTA_OUT = int(values[INPUT_PLAINTEXT]["value"], 16), int(values[output_id()]["value"], 16)
        how = f"minimum-weight single-key characteristic (SAT, {time.time() - started:.0f}s)"
    else:
        DELTA_IN, DELTA_OUT = (int(d, 16) for d in ARGS.differential)
        if ARGS.weight is None:
            _, WEIGHT = lowest_weight(endpoint_values(DELTA_IN, DELTA_OUT))
            how = f"minimum weight with these endpoints (SAT, {time.time() - started:.0f}s)"
        else:
            WEIGHT = ARGS.weight
            how = "given differential and weight"
    w = WEIGHT

    output_path = ARGS.output or f"{cipher().id}_w{w}_results.json"
    record = {
        "cipher": ARGS.cipher, "cipher_args": CIPHER_ARGS, "cipher_id": cipher().id, "rounds": ARGS.rounds,
        "block_size": BLOCK, "key_size": KEY, "input_difference": hexw(DELTA_IN, BLOCK),
        "output_difference": hexw(DELTA_OUT, OUT), "weight": w, "origin": how, "arguments": vars(ARGS),
        "finished": False, "characteristic": None, "characteristic_trails": {}, "characteristics_per_weight": {},
        "other_characteristics": [], "errors": [],
    }
    if ARGS.resume and os.path.exists(output_path):
        with open(output_path) as existing_file:
            old = json.load(existing_file)
        mismatched = [field for field in ("cipher", "rounds", "input_difference", "output_difference", "weight")
                      if old.get(field) != record[field]]
        if mismatched:
            log(f"--resume: {output_path} doesn't match this run's {mismatched}, ignoring it and starting fresh")
        else:
            record = old
            record["finished"] = False
            record["errors"] = []
            resumed = (len(record["characteristic_trails"]) + len(record["characteristics_per_weight"]) +
                       len(record["other_characteristics"]))
            log(f"--resume: reusing {resumed} already-successful job results from {output_path}")

    def save():
        temporary = output_path + ".tmp"
        with open(temporary, "w") as output_file:
            json.dump(record, output_file, indent=1)
        os.replace(temporary, output_path)

    log(header)
    log(f"{hexw(DELTA_IN, BLOCK)} -> {hexw(DELTA_OUT, OUT)}   weight {w}   ({how})   {ARGS.jobs} processes   results in {output_path}")
    save()

    scheduler = Scheduler(ARGS.jobs)
    submit = scheduler.submit
    if record["characteristic"] is None:
        submit("search", (w, 1), ("first",))
    for weight in range(w, w + ARGS.count_extra + 1):
        if str(weight) not in record["characteristics_per_weight"]:
            submit("search", (weight, None), ("count", weight))
    if record["characteristic"] is not None:
        for weight in range(max(0, w - ARGS.below), w + ARGS.extra + 1):
            if str(weight) not in record["characteristic_trails"]:
                submit("trails", (record["characteristic"], weight, weight), ("trails", weight))
        for weight_str, entry in record["characteristics_per_weight"].items():
            submit_others(int(weight_str), entry["characteristics"], record, submit)

    while scheduler:
        tag, outcome = scheduler.next_finished()
        if not outcome["ok"]:
            record["errors"].append({"job": list(tag), "error": outcome["error"]})
            log(f"ERROR in job {tag}: {outcome['error']}")
            save()
            continue
        seconds = round(outcome["seconds"])
        if tag[0] == "first":
            found, _ = outcome["result"]
            if not found:
                log(f"[1] no characteristic of weight {w} with these endpoints")
                continue
            record["characteristic"] = found[0]
            record["nonlinear_active"] = nonlinear_active(found[0])
            log(f"[1] characteristic of weight {w} found ({seconds}s), {record['nonlinear_active']} active nonlinear components")
            for weight in range(max(0, w - ARGS.below), w + ARGS.extra + 1):
                submit("trails", (found[0], weight, weight), ("trails", weight))
            for weight, entry in record["characteristics_per_weight"].items():
                submit_others(int(weight), entry["characteristics"], record, submit)
        elif tag[0] == "trails":
            trails, truncated = outcome["result"]
            record["characteristic_trails"][str(tag[1])] = {"trails": trails, "truncated": truncated, "seconds": seconds}
            masked = sum(1 for t in trails if int(t["key_mask"], 16))
            log(f"[2] characteristic, weight {tag[1]}: {len(trails)} trails, {masked} with a key mask ({seconds}s)")
        elif tag[0] == "count":
            found, complete = outcome["result"]
            record["characteristics_per_weight"][str(tag[1])] = {
                "count": len(found), "complete": complete, "seconds": seconds, "characteristics": found,
            }
            log(f"[3] weight {tag[1]}: {len(found)} characteristics with the same endpoints ({seconds}s)")
            if record["characteristic"] is not None:
                submit_others(tag[1], found, record, submit)
        elif tag[0] == "other":
            trails, truncated = outcome["result"]
            record["other_characteristics"].append(
                {"weight": tag[1], "index": tag[2], "trails": trails, "truncated": truncated, "seconds": seconds}
            )
            masked = sum(1 for t in trails if int(t["key_mask"], 16))
            log(f"[4] characteristic {tag[2]} of weight {tag[1]}: {len(trails)} trails, {masked} with a key mask ({seconds}s)")
        save()

    summarize(record, w)
    record["finished"] = True
    save()
    log("DONE")


def submit_others(weight, found, record, submit):
    if weight > WEIGHT + ARGS.diff_extra:
        return
    already_done = {(e["weight"], e["index"]) for e in record["other_characteristics"]}
    for index, characteristic in enumerate(found):
        if weight == WEIGHT and same_characteristic(characteristic, record["characteristic"]):
            continue
        if (weight, index) in already_done:
            continue
        submit("trails", (characteristic, weight, weight + ARGS.char_extra), ("other", weight, index))


def summarize(record, w):
    log("=" * 100)
    if record["errors"]:
        log(f"WARNING: {len(record['errors'])} failed jobs, see 'errors' in the JSON: the results below are PARTIAL")
    trails = [t for entry in record["characteristic_trails"].values() for t in entry["trails"]]
    if record["characteristic"] is None or not trails:
        log("SUMMARY: no characteristic analyzed")
        return
    record["characteristic_key_dependence"] = key_dependence(trails)
    truncated = any(e["truncated"] for e in record["characteristic_trails"].values())
    by_weight = {k: len(v["trails"]) for k, v in sorted(record["characteristic_trails"].items(), key=lambda kv: int(kv[0]))}
    log(f"CHARACTERISTIC: trails per weight {by_weight}{'  (TRUNCATED)' if truncated else ''}")
    log(describe(record["characteristic_key_dependence"], "CHARACTERISTIC"))
    contributions = {int(w): sum(2.0 ** -int(t["weight"]) for t in e["trails"])
                     for w, e in record["characteristic_trails"].items()}
    record["contributions_per_weight"] = contributions
    base = 2.0 ** -w
    last = max(contributions) if contributions else w
    tail = sum(value for weight, value in contributions.items() if weight > last - 2)
    record["tail_fraction"] = tail / base if base else 0.0
    record["series_open"] = record["tail_fraction"] > 1e-3
    if record["series_open"]:
        log(f"WARNING: the last two enumerated weights still account for {record['tail_fraction']:.1%} of the "
            f"characteristic's probability: series NOT convergent, p(K) values are approximate "
            f"(increase --extra)")
    elif not any(int(t["key_mask"], 16) for entry in record["characteristic_trails"].values()
                 for t in entry["trails"]):
        log(f"NOTE: no trail with a key mask up to weight {last} (= W+{last - w}); this is an upper "
            f"bound on dependence, not a proof of independence")
    counts = {int(k): v["count"] for k, v in record["characteristics_per_weight"].items()}
    if counts:
        average = sum(n * 2.0 ** (w - k) for k, n in counts.items())
        record["differential_average_times_2^w"] = average
        log(f"DIFFERENTIAL: characteristics per weight {dict(sorted(counts.items()))}; average up to weight "
            f"{max(counts)} = {average:g} * 2^-{w}")
    others = record["other_characteristics"]
    if not others and counts:
        record["differential_key_dependence"] = record["characteristic_key_dependence"]
        record["differential_analyzed_characteristics"] = 1
        record["differential_analyzed_fraction"] = 1 / record["differential_average_times_2^w"]
        log(f"DIFFERENTIAL: 1 characteristic analyzed (the main one), "
            f"{record['differential_analyzed_fraction']:.1%} of the differential")
    if others:
        all_trails = trails + [t for entry in others for t in entry["trails"]]
        record["differential_key_dependence"] = key_dependence(all_trails)
        record["differential_analyzed_characteristics"] = 1 + len(others)
        analyzed = 1 + sum(2.0 ** (w - e["weight"]) for e in others)
        fraction = ""
        if counts:
            record["differential_analyzed_fraction"] = analyzed / record["differential_average_times_2^w"]
            fraction = f", {record['differential_analyzed_fraction']:.1%} of the differential"
        truncated_others = sum(1 for e in others if e["truncated"])
        log(f"DIFFERENTIAL: {1 + len(others)} characteristics analyzed (weight <= {w + ARGS.diff_extra}){fraction}"
            f"{f', {truncated_others} truncated' if truncated_others else ''}")
        log(describe(record["differential_key_dependence"], "DIFFERENTIAL (analyzed characteristics)"))


if __name__ == "__main__":
    main()
