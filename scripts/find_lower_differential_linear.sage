import json
import itertools
import sys

if len(sys.argv) < 8:
    print("too few arguments")
    sys.exit(1)


from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher_modules.models.utils import set_fixed_variables

solver = "PARKISSAT_EXT"
core = int(sys.argv[1])

round_differential = int(sys.argv[2])
round_intermediate = int(sys.argv[3])
round_linear = int(sys.argv[4])
block_bit = int(sys.argv[5])
key_bit = int(sys.argv[6])
sweight = int(sys.argv[7])
number_of_rounds = round_differential + round_intermediate + round_linear


ublock = UblockBlockCipher(
    block_bit_size=block_bit, key_bit_size=key_bit, number_of_rounds=number_of_rounds
)

middle_part_components = []
bottom_part_components = []

for round_number in range(round_differential, round_differential + round_intermediate):
    middle_part_components.append(ublock.get_components_in_round(round_number))

for round_number in range(round_differential + round_intermediate, number_of_rounds):
    bottom_part_components.append(ublock.get_components_in_round(round_number))

middle_part_components = list(itertools.chain(*middle_part_components))
bottom_part_components = list(itertools.chain(*bottom_part_components))

middle_part_components = [component.id for component in middle_part_components]
bottom_part_components = [component.id for component in bottom_part_components]

plaintext = set_fixed_variables(
    component_id="plaintext",
    constraint_type="not_equal",
    bit_positions=range(block_bit),
    bit_values=(0,) * block_bit,
)

key = set_fixed_variables(
    component_id="key",
    constraint_type="equal",
    bit_positions=range(key_bit),
    bit_values=(0,) * key_bit,
)

ciphertext_difference = set_fixed_variables(
    component_id=ublock.get_all_components_ids()[-1],
    constraint_type="not_equal",
    bit_positions=range(block_bit),
    bit_values=(0,) * block_bit,
)

component_model_list = {
    "middle_part_components": middle_part_components,
    "bottom_part_components": bottom_part_components,
}

sat = SatDifferentialLinearModel(
    ublock,
    component_model_list,
)

trail = sat.search_xor_differential_linear_trail_down_to_weight(
    name= f"{round_differential}-{round_intermediate}-{round_linear}",
    end_weight= 0,
    fixed_values=[key, plaintext, ciphertext_difference],
    solver_name=solver,
    options= [f"-c={core}"],
    num_unknown_vars=block_bit - 1,
    start_weight=sweight, 
    log= True
)
trail["cipher"] = str(trail["cipher"])

wg = int(trail["total_weight"]) if trail["total_weight"] is not None else "NONE"
hours = round(trail["solving_time_seconds"]/3600,1)
with open(
    f"find_lowest_weight_xor_differentiallinear_trail__ublock_{block_bit}block_{key_bit}key_{number_of_rounds}rounds_{wg}weight__{round_differential}-{round_intermediate}-{round_linear}shape__{solver}solver_{core}core_{hours}hours_startWeight{sweight}.json",
    "w",
) as f:
    f.write(json.dumps(trail, indent=4))
