import sys

USAGE = (
    f"usage: sage {sys.argv[0]} cores rounds block_bit_size key_bit_size start_weight [satsolver]\n"
    "  satsolver: the Mallob solver sequence, cycled over the threads (default: k+), e.g. k+k+k+c+l+ or k_k_k_c_l_"
)
if len(sys.argv) < 6:
    print("too few arguments")
    print(USAGE)
    sys.exit(1)
elif len(sys.argv) > 7:
    print("too many arguments")
    print(USAGE)
    sys.exit(1)

import json
import numbers
import time

# for ciphers analysis
from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.name_mappings import XOR_DIFFERENTIAL

def search_xor_differential_trail_down_to_weight(
    sat, end_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, options=None, start_weight=None, log=False
):
    """
    Search, from above, a XOR differential trail of ``sat`` (a ``SatXorDifferentialModel``).

    - ``start_weight`` represent the upper bound to the expected lowest weight
    - ``end_weight`` represent the weight where (or under which) the search stops.
    - ``log`` option enable automatic save of all intermediate trail found

    The search might stop before finding end_weight if a trail with end_weight doesn't exist. In that
    case the function return the lowest weight trail.
    The function may return a solution with total_weight None if the start weight is lower than the lowest weight trail.
    In the end or solution["total_weight"] is None (because of bad ``start_weight``)
               or solution["total_weight"] <= end_weight <= start_weight
    """
    assert start_weight is None or end_weight <= start_weight
    assert end_weight >= 0

    cipher = sat._cipher
    options_string = "" if not options else "_".join(options)
    starting_from = "" if start_weight is None else f"_starting_from_weight_{start_weight}"
    test_name = f"find_xor_differential_trail_lower_than_{end_weight + 1}{starting_from}"
    # float() and int(): when run with `sage`, the literals are Sage numbers, which json cannot write
    total_time = float(0)
    max_memory = int(0)

    def save_log(searched_weight, solution):
        # Notice: times are saved for the single search in "search_times_xor_differential_trails.csv" and, as the sum
        # of previous searches, in the trail written to the .log file.
        # In this way the saved trails contain the actual time necessary to find them.
        wg = int(solution["total_weight"]) if solution["total_weight"] is not None else "NONE"
        with open("search_times_xor_differential_trails.csv", "a") as file:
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
            f"xor_differential_trail_lower_than_{end_weight + 1}{starting_from}__{cipher.id}__{wg}weight__{solver_name}"
            + ("" if not options else f"__{options_string}")
            + ".log"
        )
        with open(file_name, "a") as f:
            f.write(f"{logged_solution}\n")

    def trail_lower_or_equal(searched_weight, fixed_values):
        # searched_weight None: no bound on the weight, other than the default one of find_one_xor_differential_trail
        nonlocal total_time, max_memory
        if searched_weight is None:
            solution = sat.find_one_xor_differential_trail(
                fixed_values=fixed_values, solver_name=solver_name, options=options
            )
        else:
            start_building_time = time.time()
            sat.build_xor_differential_trail_model(weight=searched_weight, fixed_variables=fixed_values)
            end_building_time = time.time()
            solution = sat.solve(XOR_DIFFERENTIAL, solver_name=solver_name, options=options)
            solution["building_time_seconds"] = end_building_time - start_building_time
        total_time += solution["solving_time_seconds"]
        max_memory = int(max(max_memory, solution["memory_megabytes"]))
        if log:
            save_log(searched_weight, solution)

        return solution


    # the first search looks for any trail of weight at most start_weight
    actual_solution = solution = trail_lower_or_equal(start_weight,fixed_values)

    # do the actual search
    while solution["total_weight"] is not None:
        actual_solution = solution
        if solution["total_weight"] <= end_weight:
            break
        solution = trail_lower_or_equal(int(solution["total_weight"]) - 1, fixed_values)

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
rounds = int(sys.argv[2])
block_bit = int(sys.argv[3])
key_bit = int(sys.argv[4])
start_weight = int(sys.argv[5])
satsolver = sys.argv[6] if len(sys.argv) > 6 else "k+"

cipher = UblockBlockCipher(block_bit_size=block_bit, key_bit_size=key_bit, number_of_rounds=rounds)
sat = SatXorDifferentialModel(cipher)

# plaintext_z = set_fixed_variables('plaintext', 'equal', list(range(block_bit/2)), [0]*int(block_bit/2))
# plaintext_nz = set_fixed_variables('plaintext', 'not_equal', list(range(block_bit/2,block_bit)), integer_to_bit_list(0, int(block_bit/2), "big"))
# ciphertext_id = cipher.all_components()[-1].id
# ciphertext_z = set_fixed_variables(ciphertext_id, 'equal', list(range(block_bit/2)), [0]*int(block_bit/2))
# ciphertext_nz = set_fixed_variables(ciphertext_id, 'not_equal', list(range(block_bit/2,block_bit)), [0]*int(block_bit/2))

trail = search_xor_differential_trail_down_to_weight(
    sat,
    # fixed_values=[plaintext_z, plaintext_nz, ciphertext_z, ciphertext_nz],
    start_weight=start_weight,
    end_weight=0,
    solver_name=solver,
    options=[f"-t={core}", f"-satsolver={satsolver}"],
    log=True,
)

trail["cipher"] = str(trail["cipher"])
wg = int(trail["total_weight"]) if trail["total_weight"] is not None else "NONE"
hours = round(trail["solving_time_seconds"] / 3600, 1)
file_name = (
    f"find_lowest_weight_xor_differential_trail__ublock_{block_bit}block_{key_bit}key_{rounds}rounds_"
    f"{wg}weight__{solver}solver_{core}core_{hours}hours_startWeight{start_weight}.json"
)
with open(file_name, "w") as f:
    f.write(json.dumps(trail, indent=int(4), default=to_json_number))
print(f"trail saved to {file_name}")
