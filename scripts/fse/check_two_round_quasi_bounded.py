"""Bounded CLAASP check of the manuscript's 2-round uBlock-128/128 endpoints.

Run from the project root with CLAASP's quasi-differential branch:
    PYTHONPATH=/path/to/claasp sage -c 'exec(open("fse_submission/check_two_round_quasi_bounded.py").read())'

This is only a bounded search; a truncated result is not a fixed-key proof.
"""

import json
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher import Cipher
from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables

if not hasattr(Cipher, "get_all_components"):
    Cipher.get_all_components = Cipher.all_components
c = UblockBlockCipher(block_bit_size=128, key_bit_size=128, number_of_rounds=2)
q = SmtXorQuasidifferentialModel(c)
endpoint = c.all_components()[-1].id
fixed = [
    set_fixed_variables("plaintext", "equal", range(128), integer_to_bit_list(0x00400040000000004040404000000000, 128, "big")),
    set_fixed_variables("key", "equal", range(128), [0] * 128),
    set_fixed_variables(endpoint, "equal", range(128), integer_to_bit_list(0x44040000440400004000004000000000, 128, "big")),
]
print(json.dumps({"cipher": c.id, "output": endpoint, "status": "starting bounded CLAASP search"}), flush=True)
result = q.estimate_fixed_key_probability(
    min_weight=16, max_weight=16, fixed_values=fixed,
    fixed_masks=q.boundary_masks(), max_trails_per_weight=8,
    timeout_per_weight=20,
)
print(json.dumps({
    "status": "bounded only; truncated is inconclusive",
    "num_trails": result.get("num_trails"),
    "truncated": result.get("truncated"),
    "truncated_weights": result.get("truncated_weights"),
    "key_masks": [trail.get("key_mask") for trail in result.get("trails", [])],
}, indent=2), flush=True)
