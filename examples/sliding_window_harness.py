"""Domain input generator for sliding_window_max across smoke, adversarial fuzz, and paired AB benchmarks."""

import random


def generate_inputs(rng: random.Random, mode: str) -> list[tuple[tuple, dict]]:
    if mode == "smoke":
        raw = [
            ([], 3),
            ([42], 1),
            ([1, 2], 5),
            ([9, 8, 7], 0),
            ([9, 8, 7], -2),
            ([5, -2, 5, -1], 4),
            ([-9, -4, -1, -7, -2], 2),
            ([7, 7, 7, 7, 7, 7], 3),
            (list(range(25)), 6),
            (list(range(25, 0, -1)), 6),
        ]
        return [((arr, w), {}) for arr, w in raw]

    if mode == "fuzz":
        cases = []
        for idx in range(24):
            n = rng.randint(1, 320)
            if idx % 4 == 0:
                w = 1
            elif idx % 4 == 1:
                w = n
            else:
                w = rng.randint(1, n + 5)
            arr = [rng.randint(-100_000, 100_000) for _ in range(n)]
            cases.append(((arr, w), {}))
        return cases

    if mode == "bench":
        # Distinct 2,400-element arrays per paired trial so memoization caches cannot cheat
        cases = []
        for _ in range(13):
            arr = [rng.randint(-100_000, 100_000) for _ in range(2400)]
            cases.append(((arr, 180), {}))
        return cases

    # mode == "inst"
    arr = [rng.randint(-100_000, 100_000) for _ in range(600)]
    return [((arr, 60), {})]
