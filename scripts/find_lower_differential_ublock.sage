import sys

if len(sys.argv) < 6:
    print("too few arguments")
    sys.exit(1)
elif len(sys.argv) > 6:
    print("too many arguments")
    sys.exit(1)

import json
#for ciphers analysis
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher

solver = "PARKISSAT_EXT"
core = int(sys.argv[1])
rounds = int(sys.argv[2])
block_bit = int(sys.argv[3])
key_bit = int(sys.argv[4])
start_weight = int(sys.argv[5])

cipher = UblockBlockCipher(block_bit_size=block_bit, key_bit_size=key_bit, number_of_rounds=rounds)
sat = SatXorDifferentialModel(cipher)
trail = sat.search_xor_differential_trail_down_to_weight(start_weight= start_weight, end_weight=0, solver_name=solver, options=[f"-c={core}"], log=True)

trail["cipher"] = str(trail["cipher"])
wg = int(trail["total_weight"]) if trail["total_weight"] is not None else "NONE"
hours = round(trail["solving_time_seconds"]/3600,1)
with open(f"find_lowest_weight_xor_differential_trail__ublock_{block_bit}block_{key_bit}key_{rounds}rounds_{wg}weight__{solver}solver_{core}core_{hours}hours_startWeight{start_weight}.json","w") as f:
    f.write(json.dumps(trail, indent=4))
