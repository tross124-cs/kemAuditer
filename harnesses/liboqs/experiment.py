"""Collect raw per-batch decapsulation timings for an ML-KEM parameter set."""

import argparse
import gc
import os
import sys
import time

import oqs

from mutation import alter_ciphertext
from parameters import (
    add_mutation_argument,
    add_parameter_set_argument,
    add_workload_arguments,
    algorithm_name,
    resolve_arguments,
)

SAMPLE_NAMES = (
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
)


# Build the timing-experiment command-line parser.
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    add_parameter_set_argument(parser)
    add_workload_arguments(parser)
    add_mutation_argument(parser)
    parser.add_argument("--sample", choices=SAMPLE_NAMES)
    parser.add_argument("--worker", action="store_true")
    return parser


# Measure and return average decapsulation time in nanoseconds.
def measure_batch(
    kem: oqs.KeyEncapsulation,
    ciphertexts: list[bytes],
    invalid: bool,
) -> float:
    delay_ms = int(os.environ.get("KEMAUDITER_DELAY", "0"))
    if delay_ms < 0 or delay_ms > 2_147_483_647:
        raise ValueError("KEMAUDITER_DELAY must be between 0 and 2147483647 milliseconds")
    start = time.perf_counter_ns()
    for ciphertext in ciphertexts:
        if invalid and delay_ms > 0:
            deadline = time.perf_counter_ns() + delay_ms * 1_000_000
            while time.perf_counter_ns() < deadline:
                pass
        kem.decap_secret(ciphertext)
    return (time.perf_counter_ns() - start) / len(ciphertexts)


# Collect one selected sample's average decapsulation timing.
def collect_sample(algorithm: str, batch_size: int, sample: str) -> float:
    mutation_by_sample = {
        "invalid-first-bit": "first-bit",
        "invalid-last-bit": "last-bit",
        "invalid-random-bits": "random-bits",
    }
    if sample not in SAMPLE_NAMES:
        raise ValueError(f"Unsupported sample category: {sample}")
    mutation = mutation_by_sample.get(sample)
    warmup_mutation = mutation or "first-bit"

    with oqs.KeyEncapsulation(algorithm) as kem:
        warmup_public_key = kem.generate_keypair()
        warmup_ciphertext, _ = kem.encap_secret(warmup_public_key)
        kem.decap_secret(warmup_ciphertext)
        kem.decap_secret(alter_ciphertext(warmup_ciphertext, warmup_mutation))

        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            public_key = kem.generate_keypair()
            ciphertexts = []
            for _ in range(batch_size):
                ciphertext, secret = kem.encap_secret(public_key)
                if mutation is not None:
                    ciphertext = alter_ciphertext(ciphertext, mutation)
                ciphertexts.append(ciphertext)
                _ = secret
            return measure_batch(kem, ciphertexts, mutation is not None)
        finally:
            if gc_was_enabled:
                gc.enable()


# Prepare a shared key and all possible sample batches before the worker accepts a request.
def prepare_worker_batch(kem: oqs.KeyEncapsulation, batch_size: int) -> dict[str, list[bytes]]:
    mutation_by_sample = {
        "invalid-first-bit": "first-bit",
        "invalid-last-bit": "last-bit",
        "invalid-random-bits": "random-bits",
    }
    warmup_public_key = kem.generate_keypair()
    warmup_ciphertext, _ = kem.encap_secret(warmup_public_key)
    kem.decap_secret(warmup_ciphertext)
    kem.decap_secret(alter_ciphertext(warmup_ciphertext, "first-bit"))

    public_key = kem.generate_keypair()
    batches = {sample: [] for sample in SAMPLE_NAMES}
    for _ in range(batch_size):
        ciphertext, _ = kem.encap_secret(public_key)
        batches["valid"].append(ciphertext)
        for sample, mutation in mutation_by_sample.items():
            batches[sample].append(alter_ciphertext(ciphertext, mutation))
    return batches


# Run one sample or serve sample requests on stdin.
def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    settings = resolve_arguments(parser, args)

    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if not args.worker and args.sample is None:
        parser.error("provide --sample or --worker")

    algorithm = algorithm_name(settings.level)
    if algorithm not in oqs.get_enabled_kem_mechanisms():
        parser.error(
            f"{algorithm} is not enabled in this liboqs build; "
            "run check_liboqs.py to inspect enabled algorithms"
        )

    if args.worker:
        try:
            with oqs.KeyEncapsulation(algorithm) as kem:
                prepared = prepare_worker_batch(kem, settings.batch_size)
                print("KEMAUDITER_WORKER_READY=1", flush=True)
                for line in sys.stdin:
                    sample = line.strip()
                    try:
                        ciphertexts = prepared[sample]
                    except KeyError:
                        print(f"Sample run failed: Unsupported sample category: {sample}", file=sys.stderr)
                        return 1

                    gc_was_enabled = gc.isenabled()
                    gc.disable()
                    try:
                        timing = measure_batch(kem, ciphertexts, sample != "valid")
                    finally:
                        if gc_was_enabled:
                            gc.enable()

                    prepared = prepare_worker_batch(kem, settings.batch_size)
                    print(f"KEMAUDITER_SAMPLE_RESULT={timing:.9f}", flush=True)
        except Exception as error:
            print(f"Sample run failed: {error}", file=sys.stderr)
            return 1
    else:
        try:
            timing = collect_sample(algorithm, settings.batch_size, args.sample)
        except Exception as error:
            print(f"Sample run failed: {error}", file=sys.stderr)
            return 1
        print(f"KEMAUDITER_SAMPLE_RESULT={timing:.9f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
