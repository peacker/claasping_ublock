import copy

from claasp.cipher import Cipher
from claasp.name_mappings import BLOCK_CIPHER, INPUT_KEY, INPUT_PLAINTEXT


def all_components(cipher):
    return cipher.get_all_components() if hasattr(cipher, "get_all_components") else cipher.all_components()


def key_schedule_components(cipher):
    constants = {component.id for component in all_components(cipher)
                 if not [link for link in component.input_id_links if link]}
    schedule = set()
    for component in all_components(cipher):
        sources = [source for source in component.input_id_links if source not in constants]
        if sources and all(source == INPUT_KEY or source in schedule for source in sources):
            schedule.add(component.id)
    for constant in constants:
        readers = [component.id for component in all_components(cipher)
                   if constant in component.input_id_links]
        if readers and all(reader in schedule for reader in readers):
            schedule.add(constant)
    return schedule


def round_key_wires(cipher, schedule):
    wires = []
    seen = set()
    for component in all_components(cipher):
        if component.id in schedule:
            continue
        for source, positions in zip(component.input_id_links, component.input_bit_positions):
            if source != INPUT_KEY and source not in schedule:
                continue
            for position in positions:
                if (source, position) not in seen:
                    seen.add((source, position))
                    wires.append((source, position))
    return wires


def independent_round_keys(cipher):
    schedule = key_schedule_components(cipher)
    wires = round_key_wires(cipher, schedule)
    position_of = {wire: index for index, wire in enumerate(wires)}
    if not wires:
        raise ValueError(f"{cipher.id}: no key bit read by the data path")

    block_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_PLAINTEXT)]
    variant = Cipher(
        family_name=cipher.family_name + "_independent_keys",
        cipher_type=BLOCK_CIPHER,
        cipher_inputs=[INPUT_PLAINTEXT, INPUT_KEY],
        cipher_inputs_bit_size=[block_size, len(wires)],
        cipher_output_bit_size=cipher.output_bit_size,
    )

    for round_number in range(cipher.number_of_rounds):
        variant.add_round()
        for component in cipher.rounds.round_at(round_number).components:
            if component.id in schedule:
                continue
            clone = copy.deepcopy(component)
            links, positions = [], []
            for source, source_positions in zip(component.input_id_links, component.input_bit_positions):
                if source == INPUT_KEY or source in schedule:
                    links.append(INPUT_KEY)
                    positions.append([position_of[(source, p)] for p in source_positions])
                else:
                    links.append(source)
                    positions.append(list(source_positions))
            clone.input_id_links = links
            clone.input_bit_positions = positions
            variant.rounds.current_round.add_component(clone)
    return variant


def _arguments(cipher, plaintext, key):
    values = {INPUT_PLAINTEXT: plaintext, INPUT_KEY: key}
    return [values[name] for name in cipher.inputs]


def round_keys_of(cipher, key, plaintext=0):
    schedule = key_schedule_components(cipher)
    wires = round_key_wires(cipher, schedule)
    values = cipher.evaluate(_arguments(cipher, plaintext, key), intermediate_output=True)[2]
    bits = []
    for source, position in wires:
        if source == INPUT_KEY:
            size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
            bits.append((key >> (size - 1 - position)) & 1)
        else:
            size = cipher.component_from_id(source).output_bit_size
            entry = values[source]
            value = int(entry[-1] if isinstance(entry, list) else entry)
            bits.append((value >> (size - 1 - position)) & 1)
    joined = 0
    for bit in bits:
        joined = (joined << 1) | bit
    return joined


def check_equivalence(cipher, variant, samples=4, seed=1):
    import random

    rng = random.Random(seed)
    block_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_PLAINTEXT)]
    key_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
    for _ in range(samples):
        plaintext, key = rng.getrandbits(block_size), rng.getrandbits(key_size)
        expected = cipher.evaluate(_arguments(cipher, plaintext, key))
        if expected != variant.evaluate([plaintext, round_keys_of(cipher, key, plaintext)]):
            return False
    return True
