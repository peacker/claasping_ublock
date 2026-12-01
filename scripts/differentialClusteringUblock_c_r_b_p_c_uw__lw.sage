import sys, time

if len(sys.argv) < 7:
    print("too few arguments")
    sys.exit(1)
elif len(sys.argv) > 8:
    print("too many arguments")
    sys.exit(1)

core = int(sys.argv[1])
rounds = int(sys.argv[2])
block = int(sys.argv[3])
p = str(sys.argv[4])
c = str(sys.argv[5])
uw = int(sys.argv[6])
if len(sys.argv) == 8:
    lw = int(sys.argv[7])
else:
    lw = None


#for ciphers analysis
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher


cipher = UblockBlockCipher(block_bit_size=block, key_bit_size=block, number_of_rounds=rounds)
sat = SatXorDifferentialModel(cipher)
start_t = time.time()
weight_hull, trails= sat.compute_xor_differential_weight(
    plaintext= p,
    ciphertext= c,
    upper_weight= uw,
    solver_name="KISSAT_EXT",
    lower_weight= lw,
    log= True
)
end_t = time.time()
t = round((end_t-start_t)/3600,2)

with open(f"xor_differential_weight__ublock_p{block}_k{block}__r{rounds}_{weight_hull}weight__geq{lw}_leq{uw}_{p}_{c}__KISSAT_EXTsolver_id{core}_solved{t}hours.txt","w") as f:
    f.write(f"Weight: {weight_hull}\nSolving time: {t} hours\nTrails list: {trails}")
