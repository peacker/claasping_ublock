import time
import sys
import os
import signal
import traceback
import datetime
from itertools import combinations, product
from shutil import copyfileobj
import multiprocessing

from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.utils import set_fixed_variables


# ─────────────────────────────────────────────────────────────────────────────
# Global state for signal handling (main process only)
# ─────────────────────────────────────────────────────────────────────────────

_current_pool = None


def _signal_handler(signum, frame):
    """Handle SIGINT/SIGTERM in the main process - terminate the pool and exit."""
    global _current_pool
    print(f"\n[signal {signum}] Terminating workers...", file=sys.stderr)

    if _current_pool is not None:
        _current_pool.terminate()
        time.sleep(0.5)

    print("[signal] Exiting", file=sys.stderr)
    sys.exit(128 + signum)


# ─────────────────────────────────────────────────────────────────────────────
# I/O helpers
# ─────────────────────────────────────────────────────────────────────────────

def save(filename, mode, string):
    try:
        with open(filename, mode) as f:
            f.write(string)
            f.flush()
            os.fsync(f.fileno())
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
    with open(dest_filename, "a") as dest:
        for i in range(num_chunks):
            tmp = f"{temp_base}_{i}.tmp"
            try:
                with open(tmp, "r") as src:
                    copyfileobj(src, dest)
                os.remove(tmp)
            except FileNotFoundError:
                pass


# ─────────────────────────────────────────────────────────────────────────────
# Cipher class as a parameter
#
# run_impossible_differential_search() takes the cipher CLASS itself (e.g.
# BalletBlockCipher, SpeckBlockCipher) as a normal Python argument - it is
# never referenced by name/string inside these functions, so callers are
# free to pass whichever cipher they want. Passing the class object through
# multiprocessing is safe under both `fork` and `spawn` start methods: pickle
# stores classes by module+qualname reference and re-imports them in the
# worker, it never serializes the class body.
# ─────────────────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────────────────
# Core worker (runs in a subprocess)
# ─────────────────────────────────────────────────────────────────────────────

def _search_worker(
    pairs,
    cipher_class,
    cipher_kwargs,
    block_size,
    filename,
    solver_name,
    worker_id=0,
    num_workers=1,
    progress_file=None,
    progress_interval=1,
):
    """
    Search for impossible differentials over the given list of (pt_bits,
    ct_bits) pairs and append hits to *filename*. Builds the cipher/model
    once for the whole chunk, not once per pair.
    """
    cipher = cipher_class(**cipher_kwargs)
    ciphertext_id = cipher.get_all_components()[-1].id
    sat_model = SatXorDifferentialModel(cipher)

    cipher_label = str(cipher)

    key_size = cipher_kwargs["key_bit_size"]
    key_fixed = set_fixed_variables("key", "equal", range(key_size), [0] * key_size)


    total_trails = len(pairs)
    checked = 0
    worker_start = time.perf_counter()

    # Proof that the split is balanced: every worker announces how many
    # trails it was actually assigned as soon as it starts. With
    # _split_evenly() these counts should all be within 1 of each other,
    # unlike the old `len // num_cores` slicing where the last worker could
    # end up with far more work than everyone else.
    print(
        f"[worker {worker_id}/{num_workers - 1}] starting with {total_trails:,} "
        f"assigned trails ({cipher})",
        flush=True,
    )

    # Write an initial 0/total progress file immediately, before the first
    # trail even starts. A single trail can take a long time (minutes+ for
    # larger block sizes / round counts), so without this the file simply
    # doesn't exist yet if you check right after launch - which looks
    # identical to "progress logging is broken" but is really just "no
    # trail has finished yet". This write proves the worker is alive and
    # gives an honest 0% starting point.
    if progress_file:
        save(
            progress_file,
            "w",
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Cipher: {cipher}\n"
            f"Worker: {worker_id} / {num_workers - 1}\n"
            f"Updated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"\n"
            f"Trails checked (this worker):   {0:>12,} / {total_trails:,}\n"
            f"Trails remaining (this worker): {total_trails:>12,}\n"
            f"Progress (this worker):         {0.0:>11.2f}%\n"
            f"\n"
            f"Status: waiting on first trail to complete (no ETA yet)\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n",
        )

    for pt_bits, ct_bits in pairs:
        pt_diff = [0] * block_size
        for b in pt_bits:
            pt_diff[b] = 1

        ct_diff = [0] * block_size
        for b in ct_bits:
            ct_diff[b] = 1

        pt_fixed = set_fixed_variables("plaintext", "equal", range(block_size), pt_diff)
        ct_fixed = set_fixed_variables(ciphertext_id, "equal", range(block_size), ct_diff)

        fixed_vars = [pt_fixed, ct_fixed, key_fixed]
        try:
            start_time = time.perf_counter()
            result = sat_model.find_one_xor_differential_trail(
                fixed_values=fixed_vars,
                solver_name=solver_name,
            )
            elapsed_time = time.perf_counter() - start_time

            if result is not None and result.get("status") == "UNSATISFIABLE":
                msg = (
                    "\t\t{"
                    + f'"pt_bits": {list(pt_bits)}, '
                    + f'"ct_bits": {list(ct_bits)}, '
                    + f'"time_seconds": {round(elapsed_time, 4)}'
                    + "},\n"
                )
                save(filename, "a", msg)

        except Exception as e:
            error_message = (
                f"args={sys.argv}\n"
                f"Exception occurred during SAT "
                f"({cipher} pt_bits={list(pt_bits)} ct_bits={list(ct_bits)}): {repr(e)}\n\n"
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

        # Progress logging for worker 0 AND the last worker (not just
        # worker 0). With an even split (_split_evenly) their trail counts
        # differ by at most 1, so if the split is genuinely balanced these
        # two logs should show near-identical progress/ETA throughout the
        # run and finish at roughly the same time - if they diverge, that's
        # a real sign of imbalance (e.g. a cipher-specific slow region).
        #
        # Always write on the first and last trail too, not just on
        # progress_interval multiples - otherwise a worker with fewer than
        # progress_interval trails (common for small Hamming weights) would
        # never trigger a write at all and its progress file would never
        # appear.
        # Progress logging for worker 0 and the last worker.
        should_log = progress_file and (
            checked == 1
            or checked == total_trails
            or checked % progress_interval == 0
        )

        if should_log:
            try:
                elapsed_total = time.perf_counter() - worker_start
                remaining = total_trails - checked
                eta_seconds = (
                    (elapsed_total / checked) * remaining
                    if checked > 0 else 0
                )
                percentage = (checked / total_trails) * 100.0
                elapsed_str = str(datetime.timedelta(seconds=int(elapsed_total)))
                eta_str = str(datetime.timedelta(seconds=int(eta_seconds)))
                progress_msg = (
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                    f"Cipher: {cipher_label}\n"
                    f"Worker: {worker_id} / {num_workers - 1}\n"
                    f"Updated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"\n"
                    f"Trails checked (this worker):   {checked:>12,} / {total_trails:,}\n"
                    f"Trails remaining (this worker): {remaining:>12,}\n"
                    f"Progress (this worker):         {percentage:>11.2f}%\n"
                    f"\n"
                    f"Elapsed time:     {elapsed_str:>12}\n"
                    f"Time to finish:   {eta_str:>12}\n"
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                )

                save(progress_file, "w", progress_msg)

                
            except Exception:
                print(
                    f"[worker {worker_id}] progress: EXCEPTION",
                    file=sys.stderr,
                    flush=True,
                )
                traceback.print_exc()

                save(
                    "errors.log",
                    "a",
                    "\n===== PROGRESS LOGGER EXCEPTION =====\n"
                    + traceback.format_exc()
                    + "\n",
                )


# ─────────────────────────────────────────────────────────────────────────────
# Even work splitting
# ─────────────────────────────────────────────────────────────────────────────

def _split_evenly(items, num_chunks):
    """
    Split *items* into *num_chunks* lists whose sizes differ by at most 1.

    This replaces the previous `len(items) // num_cores` slicing, which
    silently dumped the entire remainder onto the last chunk (e.g. 44 items
    over 8 cores used to give 5,5,5,5,5,5,5,9 - worker 7 got ~80% more work
    than everyone else, so it kept running long after the rest had exited).
    Using divmod-based sizing instead gives 6,6,6,6,5,5,5,5: every worker's
    task count is within 1 of every other worker's, which is the best a
    static split can do.
    """
    base, remainder = divmod(len(items), num_chunks)
    chunks = []
    start = 0
    for i in range(num_chunks):
        size = base + (1 if i < remainder else 0)
        chunks.append(items[start:start + size])
        start += size
    return chunks


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_impossible_differential_search(
    cipher_class,
    num_rounds,
    block_size,
    key_size,
    input_hw,
    output_hw,
    num_cores,
    solver_name="KISSAT_EXT",
    extra_cipher_kwargs=None,
    progress_interval=1,
):
    """
    Search for impossible differentials with a given input/output Hamming
    weight, for any claasp block cipher.

    cipher_class: the cipher class itself, e.g. BalletBlockCipher or
        SpeckBlockCipher (not a string, not an instance).
    extra_cipher_kwargs: optional dict of extra constructor kwargs beyond
        block_bit_size / key_bit_size / number_of_rounds (e.g. word size,
        number of branches) for ciphers that need them.
    progress_interval: how many trails a worker processes between progress
        file writes (worker 0 and the last worker only). Defaults to 1 so
        every single trail updates the file - previously this was hardcoded
        to 20 deep inside the task-building code and wasn't actually
        reachable as a parameter at all, which is why changing it appeared
        to have no effect.
    """
    global _current_pool

    extra_cipher_kwargs = extra_cipher_kwargs or {}
    cipher_kwargs = {
        "block_bit_size": block_size,
        "key_bit_size": key_size,
        "number_of_rounds": num_rounds,
        **extra_cipher_kwargs,
    }

    # Built once in the main process purely to derive a readable label for
    # filenames/progress; each worker still builds its own instance.
    probe_cipher = cipher_class(**cipher_kwargs)

    pt_combinations = list(combinations(range(block_size), input_hw))
    ct_combinations = list(combinations(range(block_size), output_hw))
    all_pairs = list(product(pt_combinations, ct_combinations))
    total_trails = len(all_pairs)

    filename = (
        f"impossible_differential"
        f"_hwPt{input_hw}hwCt{output_hw}"
        f"__{probe_cipher}_{num_rounds}round"
        f"__{solver_name}solver_{num_cores}thread.json"
    )
    temp_base = filename[:-5]
    progress_file_worker0 = f"{temp_base}_progress_worker0.txt"
    progress_file_last = f"{temp_base}_progress_workerLast.txt"

    # Write JSON header
    header = (
        "{\n"
        f'\t"cipher": "{probe_cipher}",\n'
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

    # Split the full (pt, ct) pair list as evenly as possible across workers.
    chunks = _split_evenly(all_pairs, num_cores)

    start_total = time.perf_counter()

    pool = multiprocessing.Pool(processes=num_cores)
    _current_pool = pool

    try:
        tasks = []
        # The true "last worker" is the last chunk that actually has work -
        # for small workloads (e.g. low Hamming weights), _split_evenly()
        # legitimately gives several trailing workers 0 pairs, and those get
        # skipped below. Using len(chunks) - 1 would often land on one of
        # those empty, skipped chunks, so progress_file_last would never be
        # attached to any real task and the file would never be created.
        non_empty_indices = [i for i, subset in enumerate(chunks) if subset]
        last_index = non_empty_indices[-1] if non_empty_indices else -1
        for i, pair_subset in enumerate(chunks):
            if not pair_subset:
                continue
            if i == 0:
                progress = progress_file_worker0
            elif i == last_index:
                progress = progress_file_last
            else:
                progress = None
            tasks.append((
                pair_subset,
                cipher_class,
                cipher_kwargs,
                block_size,
                f"{temp_base}_{i}.tmp",
                solver_name,
                i,
                num_cores,
                progress,
                progress_interval,
            ))

        async_result = pool.starmap_async(_search_worker, tasks)

        while not async_result.ready():
            async_result.wait(timeout=1)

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
        if not hasattr(pool, "_terminate"):
            pool.close()
            pool.join()
        _current_pool = None

    total_time = time.perf_counter() - start_total

    # Close JSON
    save(
        filename,
        "a",
        f',\n\t"total_time_seconds": {round(total_time, 2)},\n'
        '\t"impossible_differentials": [\n',
    )

    _merge_and_cleanup(filename, temp_base, num_cores)
    save(filename, "a", "\t]\n}")

    # Clean up progress files
    for pf in (progress_file_worker0, progress_file_last):
        try:
            os.remove(pf)
        except FileNotFoundError:
            pass

    print(
        f"[done] {probe_cipher} {num_rounds}r {block_size}b {key_size}k "
        f"hwPT={input_hw} hwCT={output_hw} → {filename} "
        f"({round(total_time, 2)}s)"
    )
    return filename


# ─────────────────────────────────────────────────────────────────────────────
# Driver
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    multiprocessing.freeze_support()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    # ─────────────────────────────────────────────────────────────────────
    # Cipher selection lives here, in __main__, and nowhere else. The
    # functions above are cipher-agnostic - run_impossible_differential_search()
    # just takes whatever class it's handed - so switching cipher is a
    # one-line change here (or, from other code, simply calling that
    # function with a different class):
    #
    #   from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
    #   CIPHER_CLASS = SpeckBlockCipher
    #   EXTRA_CIPHER_KWARGS = {}  # e.g. {"number_of_blocks": 2} if the cipher needs it
    # ─────────────────────────────────────────────────────────────────────
    CIPHER_CLASS = UblockBlockCipher
    EXTRA_CIPHER_KWARGS = {}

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
        num_rounds = int(sys.argv[1])
        num_cores = int(sys.argv[2])
        block_size = int(sys.argv[3])
        key_size = int(sys.argv[4])
        input_hw = int(sys.argv[5])
        output_hw = int(sys.argv[6])

        run_impossible_differential_search(
            cipher_class=CIPHER_CLASS,
            num_rounds=num_rounds,
            block_size=block_size,
            key_size=key_size,
            input_hw=input_hw,
            output_hw=output_hw,
            num_cores=num_cores,
            extra_cipher_kwargs=EXTRA_CIPHER_KWARGS,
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
