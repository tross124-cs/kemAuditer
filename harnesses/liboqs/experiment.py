"""Collect raw per-batch decapsulation timings for an ML-KEM parameter set."""

import argparse
import gc
import random
import time
from pathlib import Path

import oqs

from mutation import alter_ciphertext
from parameters import (
    add_mutation_argument,
    add_parameter_set_argument,
    add_workload_arguments,
    algorithm_name,
    resolve_arguments,
)
from results import write_timing_results


HARNESS_DIR = Path(__file__).resolve().parent
RESULTS_DIR = HARNESS_DIR / "results"
LIBRARY_NAME = HARNESS_DIR.name


# Build the timing-experiment command-line parser.
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    add_parameter_set_argument(parser)
    add_workload_arguments(parser)
    add_mutation_argument(parser)
    parser.add_argument(
        "--output",
        type=Path,
        help="JSON filename saved inside results/ (default includes the run settings)",
    )
    return parser


# Measure and return average decapsulation time in nanoseconds.
def measure_batch(kem: oqs.KeyEncapsulation, ciphertexts: list[bytes]) -> float:
    start = time.perf_counter_ns()
    for ciphertext in ciphertexts:
        kem.decap_secret(ciphertext)
    return (time.perf_counter_ns() - start) / len(ciphertexts)


# Collect raw valid and invalid decapsulation samples across N batches.
def collect_timings(
    algorithm: str,
    batches: int,
    batch_size: int,
    mutation: str,
    debug: bool,
) -> dict[str, list[float]]:
    timings = {"valid": [], "invalid": []}

    with (
        oqs.KeyEncapsulation(algorithm) as valid_kem,
        oqs.KeyEncapsulation(algorithm) as invalid_kem,
    ):
        valid_public_key = valid_kem.generate_keypair()
        warmup_ciphertext, _ = valid_kem.encap_secret(valid_public_key)
        valid_kem.decap_secret(warmup_ciphertext)
        invalid_warmup = alter_ciphertext(warmup_ciphertext, mutation)
        valid_kem.decap_secret(invalid_warmup)

        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for batch in range(batches):
                if debug:
                    print(f"Timing batch {batch + 1}/{batches}", flush=True)

                valid_public_key = valid_kem.generate_keypair()
                invalid_public_key = invalid_kem.generate_keypair()
                valid_encapsulated = [
                    valid_kem.encap_secret(valid_public_key)
                    for _ in range(batch_size)
                ]
                invalid_encapsulated = [
                    invalid_kem.encap_secret(invalid_public_key)
                    for _ in range(batch_size)
                ]
                valid = [ciphertext for ciphertext, _ in valid_encapsulated]
                invalid = [
                    alter_ciphertext(ciphertext, mutation)
                    for ciphertext, _ in invalid_encapsulated
                ]
                groups = {
                    "valid": (valid_kem, valid),
                    "invalid": (invalid_kem, invalid),
                }

                order = list(groups)
                random.shuffle(order)
                for name in order:
                    kem, ciphertexts = groups[name]
                    timings[name].append(measure_batch(kem, ciphertexts))
        finally:
            if gc_was_enabled:
                gc.enable()

    return timings


# Run the workload and export raw timing JSON to results/.
def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    settings = resolve_arguments(parser, args)

    if args.output is not None and (
        args.output.is_absolute()
        or args.output.name in ("", ".", "..")
        or args.output.name != str(args.output)
    ):
        parser.error("--output must be a filename saved inside results/")

    algorithm = algorithm_name(settings.level)
    if algorithm not in oqs.get_enabled_kem_mechanisms():
        parser.error(
            f"{algorithm} is not enabled in this liboqs build; "
            "run check_liboqs.py to inspect enabled algorithms"
        )

    timings = collect_timings(
        algorithm,
        settings.batches,
        settings.batch_size,
        settings.mutation,
        settings.debug,
    )
    output_filename = args.output or Path(
        f"timing_results_{LIBRARY_NAME}_{algorithm.lower()}_{settings.mutation}_"
        f"n{settings.batches}_b{settings.batch_size}.json"
    )
    output_path = RESULTS_DIR / output_filename
    write_timing_results(
        output_path,
        LIBRARY_NAME,
        algorithm,
        int(settings.level),
        settings.batches,
        settings.batch_size,
        settings.mutation,
        settings.verify_correctness,
        timings,
    )
    print(f"Raw timing samples saved to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
