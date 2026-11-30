import sys

USAGE = (
    f"usage: sage {sys.argv[0]} cores round_differential round_intermediate round_linear block_bit_size key_bit_size "
    "start_weight [satsolver]\n"
    "  satsolver: the Mallob solver sequence, cycled over the threads (default: k+), e.g. k+k+k+c+l+ or k_k_k_c_l_"
)
if len(sys.argv) < 8:
    print("too few arguments")
    print(USAGE)
    sys.exit(1)
elif len(sys.argv) > 9:
    print("too many arguments")
    print(USAGE)
    sys.exit(1)

import json
import numbers
import time

# for ciphers analysis
from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher

XOR_DIFFERENTIAL_LINEAR = "XOR_DIFFERENTIAL_LINEAR_MODEL"


def search_xor_differential_linear_trail_down_to_weight(
    sat,
    end_weight,
    fixed_values=[],
    solver_name=solvers.SOLVER_DEFAULT,
    options=None,
    num_unknown_vars=None,
    start_weight=None,
    log=False,
):
    """
    Search, from above, a XOR differential-linear trail of ``sat`` (a ``SatDifferentialLinearModel``).

    The weight of a trail is the probability weight of the top (differential) part plus twice the correlation
    weight of the bottom (linear) part; the middle (truncated) part is deterministic.

    - ``start_weight`` represent the upper bound to the expected lowest weight
    - ``end_weight`` represent the weight where (or under which) the search stops.
    - ``num_unknown_vars`` upper bound to the number of unknown bits in the output of the middle part
    - ``log`` option enable automatic save of all intermediate trail found

    The search might stop before finding end_weight if a trail with end_weight doesn't exist. In that
    case the function return the lowest weight trail.
    The function may return a solution with total_weight None if the start weight is lower than the lowest weight trail.
    In the end or solution["total_weight"] is None (because of bad ``start_weight``)
               or solution["total_weight"] <= end_weight <= start_weight
    """
    assert start_weight is None or end_weight <= start_weight
    assert end_weight >= 0

    cipher = sat.cipher
    options_string = "" if not options else "_".join(options)
    starting_from = "" if start_weight is None else f"_starting_from_weight_{start_weight}"
    test_name = f"find_xor_differential_linear_trail_lower_than_{end_weight + 1}{starting_from}"
    # float() and int(): when run with `sage`, the literals are Sage numbers, which json cannot write
    total_time = float(0)
    max_memory = int(0)
    fixed_values_constraints = sat.fix_variables_value_constraints(
        fixed_values, sat.regular_components, sat.truncated_components, sat.linear_components
    )

    def save_log(searched_weight, solution):
        # Notice: times are saved for the single search in "search_times_xor_differential_linear_trails.csv" and, as
        # the sum of previous searches, in the trail written to the .log file.
        # In this way the saved trails contain the actual time necessary to find them.
        wg = int(solution["total_weight"]) if solution["total_weight"] is not None else "NONE"
        with open("search_times_xor_differential_linear_trails.csv", "a") as file:
            file.write(
                f"{start_weight}, {end_weight}, {cipher.number_of_rounds}, {cipher.family_name}, {searched_weight}, "
                f"{wg}, {solution['solving_time_seconds']:.5g}, {total_time:.5g}, {solver_name}"
                + ("" if not options else f", {options_string}")
                + "\n"
            )
        logged_solution = dict(solution)
        logged_solution["solving_time_seconds"] = total_time
        logged_solution["memory_megabytes"] = max_memory
        logged_solution["test_name"] = test_name
        file_name = (
            f"xor_differential_linear_trail_lower_than_{end_weight + 1}{starting_from}__{cipher.id}__{wg}weight__"
            f"{solver_name}"
            + ("" if not options else f"__{options_string}")
            + ".log"
        )
        with open(file_name, "a") as f:
            f.write(f"{logged_solution}\n")

    def trail_lower_or_equal(searched_weight):
        # searched_weight None: no bound on the weight
        nonlocal total_time, max_memory
        start_building_time = time.time()
        sat.build_xor_differential_linear_model(
            weight=-1 if searched_weight is None else searched_weight, num_unknown_vars=num_unknown_vars
        )
        sat.model_constraints.extend(fixed_values_constraints)
        end_building_time = time.time()
        solution = sat.solve(XOR_DIFFERENTIAL_LINEAR, solver_name=solver_name, options=options)
        solution["building_time_seconds"] = end_building_time - start_building_time
        total_time += solution["solving_time_seconds"]
        max_memory = int(max(max_memory, solution["memory_megabytes"]))
        if log:
            save_log(searched_weight, solution)

        return solution

    # the first search looks for any trail of weight at most start_weight
    actual_solution = solution = trail_lower_or_equal(start_weight)

    # do the actual search
    while solution["total_weight"] is not None:
        actual_solution = solution
        if solution["total_weight"] <= end_weight:
            break
        solution = trail_lower_or_equal(int(solution["total_weight"]) - 1)

    actual_solution["solving_time_seconds"] = total_time
    actual_solution["memory_megabytes"] = max_memory
    actual_solution["test_name"] = test_name

    return actual_solution


def to_json_number(value):
    # Sage numbers (e.g. Integer, RealNumber), which json cannot write, as Python numbers
    if isinstance(value, numbers.Integral):
        return int(value)
    if isinstance(value, numbers.Real):
        return float(value)
    raise TypeError(f"Object of type {value.__class__.__name__} is not JSON serializable")


solver = "MALLOB_EXT"
core = int(sys.argv[1])
round_differential = int(sys.argv[2])
round_intermediate = int(sys.argv[3])
round_linear = int(sys.argv[4])
block_bit = int(sys.argv[5])
key_bit = int(sys.argv[6])
start_weight = int(sys.argv[7])
satsolver = sys.argv[8] if len(sys.argv) > 8 else "k+"
rounds = round_differential + round_intermediate + round_linear
shape = f"{round_differential}-{round_intermediate}-{round_linear}"

cipher = UblockBlockCipher(block_bit_size=block_bit, key_bit_size=key_bit, number_of_rounds=rounds)
# components_in_round was named get_components_in_round in older claasp versions
components_in_round = getattr(cipher, "components_in_round", None) or cipher.get_components_in_round

middle_part_components = [
    component.id
    for round_number in range(round_differential, round_differential + round_intermediate)
    for component in components_in_round(round_number)
]
bottom_part_components = [
    component.id
    for round_number in range(round_differential + round_intermediate, rounds)
    for component in components_in_round(round_number)
]
sat = SatDifferentialLinearModel(
    cipher,
    {"middle_part_components": middle_part_components, "bottom_part_components": bottom_part_components},
)

# single-key setting, non-zero input difference and non-zero output mask
plaintext = set_fixed_variables("plaintext", "not_equal", list(range(block_bit)), [0] * block_bit)
key = set_fixed_variables("key", "equal", list(range(key_bit)), [0] * key_bit)
ciphertext_mask = set_fixed_variables(
    cipher.all_components()[-1].id, "not_equal", list(range(block_bit)), [0] * block_bit
)

trail = search_xor_differential_linear_trail_down_to_weight(
    sat,
    fixed_values=[key, plaintext, ciphertext_mask],
    start_weight=start_weight,
    end_weight=0,
    solver_name=solver,
    options=[f"-t={core}", f"-satsolver={satsolver}"],
    num_unknown_vars=block_bit - 1,
    log=True,
)

trail["cipher"] = str(trail["cipher"])
wg = int(trail["total_weight"]) if trail["total_weight"] is not None else "NONE"
hours = round(trail["solving_time_seconds"] / 3600, 1)
file_name = (
    f"find_lowest_weight_xor_differential_linear_trail__ublock_{block_bit}block_{key_bit}key_{rounds}rounds_"
    f"{wg}weight__{shape}shape__{solver}solver_{core}core_{hours}hours_startWeight{start_weight}.json"
)
with open(file_name, "w") as f:
    f.write(json.dumps(trail, indent=int(4), default=to_json_number))
print(f"trail saved to {file_name}")
