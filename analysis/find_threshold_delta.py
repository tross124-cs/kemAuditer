"""Find the smallest nanosecond offset that separates every archive KS test."""

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path

from scipy.stats import ks_2samp


INVALID_SAMPLES = (
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
    "invalid",
)


def read_timings(results: object, sample_name: str) -> list[float]:
    if not isinstance(results, dict):
        raise ValueError("Result JSON must contain an object.")
    values = results.get(sample_name)
    if not isinstance(values, list) or not values:
        raise ValueError(f"'{sample_name}' must be a non-empty timing array.")

    timings = []
    for index, value in enumerate(values):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(
                f"'{sample_name}[{index}]' must be a finite number."
            )
        timing = float(value)
        if not math.isfinite(timing):
            raise ValueError(
                f"'{sample_name}[{index}]' must be a finite number."
            )
        timings.append(timing)
    return timings


def load_tests(
    archive_dir: Path,
    sample_count: int,
    seed: int | None,
) -> list[tuple[Path, str, list[float], list[float]]]:
    if not archive_dir.is_dir():
        raise ValueError(f"Archive directory does not exist: {archive_dir}")

    print(f"Scanning JSON files recursively under {archive_dir}...", flush=True)
    json_paths = sorted(path for path in archive_dir.rglob("*.json"))
    print(f"Found {len(json_paths)} JSON files.", flush=True)
    if len(json_paths) < sample_count:
        raise ValueError(
            f"Requested L={sample_count}, but archive contains only "
            f"{len(json_paths)} JSON files."
        )

    rng = random.Random(seed)
    selected_paths = sorted(rng.sample(json_paths, sample_count))
    print(
        f"Randomly selected {sample_count} JSON file(s)"
        f"{'' if seed is None else f' with seed={seed}'}.",
        flush=True,
    )

    tests = []
    for json_count, path in enumerate(selected_paths, start=1):
        print(
            f"Loading selected JSON file {json_count}/{sample_count}: "
            f"{path.relative_to(archive_dir)}",
            flush=True,
        )
        try:
            with path.open("r", encoding="utf-8") as file:
                results = json.load(file)
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"Could not read {path}: {error}") from error

        valid = read_timings(results, "valid")
        for sample_name in INVALID_SAMPLES:
            if isinstance(results, dict) and sample_name in results:
                invalid = read_timings(results, sample_name)
                tests.append((path, sample_name, valid, invalid))
                print(
                    f"Loaded test {path.name} / {sample_name}: "
                    f"{len(valid)} valid, {len(invalid)} invalid",
                    flush=True,
                )

    if not tests:
        raise ValueError("No valid-versus-invalid timing groups found.")
    print(
        f"Finished loading: {sample_count} selected JSON files, "
        f"{len(tests)} KS tests.",
        flush=True,
    )
    return tests


def p_value(valid: list[float], invalid: list[float], delta: float) -> float:
    return float(
        ks_2samp(
            valid,
            [value + delta for value in invalid],
            alternative="two-sided",
        ).pvalue
    )


def all_significant(
    tests: list[tuple[Path, str, list[float], list[float]]],
    alpha: float,
    delta: float,
) -> tuple[bool, dict[tuple[Path, str], float]]:
    p_values = {}
    for path, sample_name, valid, invalid in tests:
        p_values[(path, sample_name)] = p_value(valid, invalid, delta)
    return all(value < alpha for value in p_values.values()), p_values


def find_threshold(
    tests: list[tuple[Path, str, list[float], list[float]]],
    alpha: float,
    start_delta_ns: float,
) -> tuple[float, dict[tuple[Path, str], float]]:
    search_started = time.monotonic()
    print(
        f"Building candidate deltas starting at {start_delta_ns:.9f} ns "
        f"({start_delta_ns / 1e6:.9f} ms)...",
        flush=True,
    )
    candidates = {start_delta_ns}

    for test_index, (_, _, valid, invalid) in enumerate(tests, start=1):
        candidates.update(
            valid_value - invalid_value
            for valid_value in valid
            for invalid_value in invalid
        )
        candidates.add(
            max(valid) - min(invalid) + 1.0
        )
        print(
            f"Built candidates for test {test_index}/{len(tests)} "
            f"(current unique count={len(candidates)})",
            flush=True,
        )

    positive_candidates = sorted(
        candidate
        for candidate in candidates
        if candidate >= start_delta_ns
    )
    print(
        f"Candidate deltas ready: {len(positive_candidates)} "
        f"(range {positive_candidates[0]:.9f} to "
        f"{positive_candidates[-1]:.9f} ns)",
        flush=True,
    )

    for candidate_index, candidate in enumerate(positive_candidates, start=1):
        if candidate_index == 1 or candidate_index % 100 == 0:
            print(
                f"Testing candidates {candidate_index}/{len(positive_candidates)} "
                f"({time.monotonic() - search_started:.2f}s elapsed)...",
                flush=True,
            )
        significant, p_values = all_significant(tests, alpha, candidate)
        maximum_p_value = max(p_values.values())
        print(
            f"Trying delta={candidate:.9f} ns "
            f"({candidate / 1e6:.9f} ms); "
            f"maximum p-value={maximum_p_value:.6g}",
            flush=True,
        )
        if significant:
            return candidate, p_values

    return math.inf, all_significant(tests, alpha, max(positive_candidates))[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_folder", type=Path)
    parser.add_argument(
        "L",
        type=int,
        help="number of random result JSON files to sample",
    )
    parser.add_argument(
        "--alpha",
        type=float,
        default=0.05,
        help="significance threshold (default: 0.05)",
    )
    parser.add_argument(
        "--start-ms",
        type=float,
        default=0.0,
        help="begin testing candidate deltas at this many milliseconds (default: 0)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        help="optional random seed for reproducible file selection",
    )
    args = parser.parse_args()

    if args.L < 1:
        parser.error("L must be a positive integer")
    if not math.isfinite(args.alpha) or args.alpha <= 0 or args.alpha >= 1:
        parser.error("--alpha must be between 0 and 1")
    if not math.isfinite(args.start_ms) or args.start_ms < 0:
        parser.error("--start-ms must be a finite nonnegative number")

    try:
        archive_dir = args.archive_folder.resolve()
        tests = load_tests(archive_dir, args.L, args.seed)
        threshold, final_p_values = find_threshold(
            tests,
            args.alpha,
            args.start_ms * 1e6,
        )
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(f"Archive: {archive_dir}")
    print(f"L: {args.L}")
    if args.seed is not None:
        print(f"Seed: {args.seed}")
    print(f"KS tests: {len(tests)}")
    print(f"Alpha: {args.alpha:.6g}")
    print(f"Start candidate: {args.start_ms:.9f} ms")

    if not math.isfinite(threshold):
        print("Threshold: not found")
        return 1

    print(f"Threshold delta: {threshold:.9f} ns ({threshold / 1e6:.9f} ms)")
    print("P-values at threshold:")
    for (path, sample_name), p_value in sorted(
        final_p_values.items(),
        key=lambda item: (str(item[0][0]), item[0][1]),
    ):
        print(f"  {path.relative_to(archive_dir)} | {sample_name}: p={p_value:.6g}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
