import time
import sys
import os
import signal
from os import remove
import traceback
import datetime
from itertools import combinations
from shutil import copyfileobj
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
from claasp.cipher_modules.models.utils import set_fixed_variables

import multiprocessing


# ─────────────────────────────────────────────────────────────────────────────
# Global state for signal handling
# ─────────────────────────────────────────────────────────────────────────────

_current_pool = None


def _signal_handler(signum, frame):
    """Handle SIGINT/SIGTERM - terminate the pool and exit"""
    global _current_pool
    
    # FIX: Convert signum to Python int
    sig_num = int(signum)
    
    print(f"\n[signal {sig_num}] Terminating workers...", file=sys.stderr)
    
    if _current_pool is not None:
        _current_pool.terminate()
        # FIX: Convert sleep duration to float
        time.sleep(float(0.5))
    
    print("[signal] Exiting", file=sys.stderr)
    sys.exit(128 + sig_num)


# ─────────────────────────────────────────────────────────────────────────────
# I/O helpers
# ─────────────────────────────────────────────────────────────────────────────

def save(filename, mod, string):
    try:
        with open(filename, mod) as f:
            f.write(string)
    except Exception as e:
        error_data = (
            f"Exception occurred while saving results ({sys.argv}): {str(e)}\n"
            + "-" * 60
            + f" end={datetime.datetime.now()}\n\n"
        )
        with open("errors.log", "a") as f:
            f.write(error_data)


def _merge_and_cleanup(dest_filename, temp_base, num_chunks):
    """Append all chunk temp files into dest_filename, then delete them."""
    # FIX: Convert to Python int for range()
    n_chunks = int(num_chunks)
    
    with open(dest_filename, "a") as dest:
        for i in range(n_chunks):
            tmp = f"{temp_base}_{i}.tmp"
            try:
                with open(tmp, "r") as src:
                    copyfileobj(src, dest)
                remove(tmp)
            except FileNotFoundError:
                pass


# ─────────────────────────────────────────────────────────────────────────────
# Core worker (runs in a subprocess)
# ─────────────────────────────────────────────────────────────────────────────

def _search_worker(
    pt_combinations,
    ct_combinations,
    block_size,
    key_size,
    num_rounds,
    filename,
    worker_id=0,
    progress_file=None,
    progress_interval=10,
):
    """
    Search for zero correlation trails over the given (pt, ct) combination
    subsets and append hits to *filename*.
    """
    # FIX: Convert all numeric parameters to Python types
    block_size = int(block_size)
    key_size = int(key_size)
    num_rounds = int(num_rounds)
    worker_id = int(worker_id)
    progress_interval = int(progress_interval)
    
    uBlock = UblockBlockCipher(
        block_bit_size=block_size,
        key_bit_size=key_size,
        number_of_rounds=num_rounds,
    )
    ciphertext_id = uBlock.get_all_components()[-1].id
    sat_model = SatXorLinearModel(uBlock)

    total_trails = len(pt_combinations) * len(ct_combinations)
    checked = 0
    worker_start = time.perf_counter()
    cipher_name = f"uBlock_{num_rounds}r_{block_size}b_{key_size}k"

    for pt_bits in pt_combinations:
        for ct_bits in ct_combinations:
            pt_diff = [0] * block_size
            for b in pt_bits:
                pt_diff[b] = 1

            ct_diff = [0] * block_size
            for b in ct_bits:
                ct_diff[b] = 1

            pt_fixed = set_fixed_variables("plaintext", "equal", range(block_size), pt_diff)
            ct_fixed = set_fixed_variables(ciphertext_id, "equal", range(block_size), ct_diff)

            fixed_vars = [pt_fixed, ct_fixed]
            try:
                start_time = time.perf_counter()
                result = sat_model.find_one_xor_linear_trail(
                    fixed_values=fixed_vars,
                    solver_name="CRYPTOMINISAT_EXT",
                )
                elapsed_time = time.perf_counter() - start_time

                if result is not None and result.get("status") == "UNSATISFIABLE":
                    msg = (
                        "\t\t{"
                        + f'"pt_bits": {list(pt_bits)}, '
                        + f'"ct_bits": {list(ct_bits)}, '
                        # FIX: Convert elapsed_time to float before rounding
                        + f'"time_seconds": {round(float(elapsed_time), 4)}'
                        + "},\n"
                    )
                    save(filename, "a", msg)

            except Exception as e:
                error_message = (
                    f"args={sys.argv}\n"
                    f"Exception occurred during SAT "
                    f"({num_rounds}r {block_size}b {key_size}k "
                    f"pt_bits={list(pt_bits)} ct_bits={list(ct_bits)}): {repr(e)}\n\n"
                    f"Traceback:\n{traceback.format_exc()}"
                    + "-" * 60
                    + f" time={datetime.datetime.now()}\n\n"
                )
                save("errors.log", "a", error_message)
                msg = (
                    f'\t\t"error": "time={datetime.datetime.now()} '
                    f"pt_bits={list(pt_bits)} ct_bits={list(ct_bits)}): {repr(e)}\",\n"
                )
                save(filename, "a", msg)

            checked += 1

            # Progress update for worker 0 only
            if progress_file is not None and checked % progress_interval == 0:
                elapsed_total = time.perf_counter() - worker_start
                remaining = total_trails - checked
                
                # FIX: Convert ALL numbers to Python types before formatting
                checked_py = int(checked)
                total_py = int(total_trails)
                remaining_py = int(remaining)
                elapsed_total_py = float(elapsed_total)
                
                # FIX: ETA calculation with Python floats
                if checked_py > 0:
                    eta_seconds = (elapsed_total_py / checked_py) * remaining_py
                else:
                    eta_seconds = 0
                
                # FIX: Percentage with Python float
                if total_py > 0:
                    percentage = (float(checked_py) / float(total_py)) * 100.0
                else:
                    percentage = 0.0
                
                # FIX: Use Python ints for timedelta
                elapsed_str = str(datetime.timedelta(seconds=int(elapsed_total_py)))
                eta_str = str(datetime.timedelta(seconds=int(eta_seconds)))
                
                progress_msg = (
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                    f"Cipher: {cipher_name}\n"
                    f"Worker: {worker_id}\n"
                    f"Updated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"\n"
                    f"Trails checked:   {checked_py:>12,} / {total_py:,}\n"
                    f"Trails remaining: {remaining_py:>12,}\n"
                    f"Progress:         {percentage:>11.2f}%\n"
                    f"\n"
                    f"Elapsed time:     {elapsed_str:>12}\n"
                    f"Time to finish:   {eta_str:>12}\n"
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                )
                
                save(progress_file, "w", progress_msg)


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_zero_correlation_search(
    num_rounds,
    block_size,
    key_size,
    input_hw,
    output_hw,
    num_cores,
    solver_name="CRYPTOMINISAT_EXT",
):
    """
    Search for zero correlation trails with a given input/output Hamming weight.
    """
    global _current_pool
    
    # FIX: Convert all parameters to Python ints
    num_rounds = int(num_rounds)
    block_size = int(block_size)
    key_size = int(key_size)
    input_hw = int(input_hw)
    output_hw = int(output_hw)
    num_cores = int(num_cores)
    
    pt_combinations = list(combinations(range(block_size), input_hw))
    ct_combinations = list(combinations(range(block_size), output_hw))

    filename = (
        f"zero_correlation"
        f"_hwPt{input_hw}hwCt{output_hw}"
        f"__uBlock_{num_rounds}round_{block_size}block_{key_size}key"
        f"__{solver_name}solver_{num_cores}thread.json"
    )
    temp_base = filename[:-5]
    progress_file = f"{temp_base}_progress.txt"

    # Write JSON header
    header = (
        "{\n"
        f'\t"cipher": "uBlock",\n'
        f'\t"block_size": {block_size},\n'
        f'\t"key_size": {key_size},\n'
        f'\t"num_rounds": {num_rounds},\n'
        f'\t"input_hamming_weight": {input_hw},\n'
        f'\t"output_hamming_weight": {output_hw},\n'
        f'\t"num_cores": {num_cores},\n'
        f'\t"solver_name": "{solver_name}"'
    )
    save(filename, "w", header)

    # Pre-create temp files
    for i in range(num_cores):
        save(f"{temp_base}_{i}.tmp", "w", "")

    # Split plaintext combinations across workers
    pt_chunk_size = max(1, len(pt_combinations) // num_cores)

    print("len =", len(pt_combinations))
    print("num_cores =", num_cores)
    print("pt_chunk_size =", pt_chunk_size)
    
    start_total = time.perf_counter()

    # Create pool and store it globally for signal handler
    pool = multiprocessing.Pool(processes=num_cores)
    _current_pool = pool
    
    try:
        # Prepare tasks
        tasks = []
        for i in range(num_cores):
            if i < num_cores - 1:
                pt_subset = pt_combinations[pt_chunk_size * i : pt_chunk_size * (i + 1)]
            else:
                pt_subset = pt_combinations[pt_chunk_size * i :]
            print(len(pt_subset), f"[{pt_subset[0]}, ..., {pt_subset[-1]}]")
            if pt_subset:
                progress = progress_file if i == 0 or i == num_cores-1 else None
                tasks.append((
                    pt_subset,
                    ct_combinations,
                    block_size,
                    key_size,
                    num_rounds,
                    f"{temp_base}_{i}.tmp",
                    i,
                    progress,
                    1,
                ))
        
        # Run tasks with async and wait for completion
        async_result = pool.starmap_async(_search_worker, tasks)
        
        # Wait for completion with a loop that allows signal handling
        while not async_result.ready():
            async_result.wait(timeout=1)
        
        # Check for exceptions
        try:
            async_result.get()
        except Exception as e:
            print(f"Error in workers: {e}", file=sys.stderr)
            raise
            
    except KeyboardInterrupt:
        print("\n[interrupt] Terminating pool...", file=sys.stderr)
        pool.terminate()
        pool.join()
        print("[interrupt] Cleaned up", file=sys.stderr)
        raise
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        pool.terminate()
        pool.join()
        raise
    finally:
        if not hasattr(pool, '_terminate'):
            pool.close()
            pool.join()
        _current_pool = None

    total_time = time.perf_counter() - start_total

    # Close JSON
    save(
        filename,
        "a",
        # FIX: Convert total_time to float
        f',\n\t"total_time_seconds": {round(float(total_time), 2)},\n'
        '\t"zero_correlation_trails": [\n',
    )

    _merge_and_cleanup(filename, temp_base, num_cores)
    save(filename, "a", "\t]\n}")

    # Clean up progress file
    try:
        remove(progress_file)
    except FileNotFoundError:
        pass

    print(
        f"[done] {num_rounds}r {block_size}b {key_size}k "
        f"hwPT={input_hw} hwCT={output_hw} → {filename} "
        # FIX: Convert total_time to float
        f"({round(float(total_time), 2)}s)"
    )
    return filename


# ─────────────────────────────────────────────────────────────────────────────
# Driver
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Required for multiprocessing on Windows/Mac
    multiprocessing.freeze_support()

    # Install signal handlers
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    # Usage:
    # python3 file.py <rounds> <cores> <block_bits> <key_bits> <input_hw> <output_hw>
    #
    # Example:
    # python3 file.py 6 8 128 128 1 2 &

    if len(sys.argv) != 7:
        print(
            f"Usage: python3 {sys.argv[0]} "
            "<rounds> <cores> <block_bits> <key_bits> <input_hw> <output_hw>",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        num_cores = int(sys.argv[1])
        num_rounds = int(sys.argv[2])
        block_size = int(sys.argv[3])
        key_size = int(sys.argv[4])
        input_hw = int(sys.argv[5])
        output_hw = int(sys.argv[6])

        run_zero_correlation_search(
            num_rounds=num_rounds,
            block_size=block_size,
            key_size=key_size,
            input_hw=input_hw,
            output_hw=output_hw,
            num_cores=num_cores,
        )

    except KeyboardInterrupt:
        print("\n[main] Interrupted by user", file=sys.stderr)
        sys.exit(1)

    except ValueError:
        print("[main] All arguments must be integers", file=sys.stderr)
        sys.exit(1)

    except Exception as e:
        print(f"[main] Error: {e}", file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
