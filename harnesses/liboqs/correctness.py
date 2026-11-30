"""Check valid decapsulation and implicit rejection for an ML-KEM parameter set."""

import argparse

import oqs

from mutation import alter_ciphertext
from parameters import (
    add_mutation_argument,
    add_parameter_set_argument,
    add_workload_arguments,
    algorithm_name,
    resolve_arguments,
)


# Build the correctness-check command-line parser.
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    add_parameter_set_argument(parser)
    add_workload_arguments(parser)
    add_mutation_argument(parser)
    return parser


# Return valid-secret mismatch and invalid-secret match counts.
def verify(
    algorithm: str,
    batches: int,
    batch_size: int,
    mutation: str,
    debug: bool,
) -> tuple[int, int]:
    valid_secret_mismatches = 0
    invalid_secret_matches = 0

    with oqs.KeyEncapsulation(algorithm) as kem:
        for batch in range(batches):
            if debug:
                print(f"Correctness batch {batch + 1}/{batches}", flush=True)

            public_key = kem.generate_keypair()
            encapsulated = [
                kem.encap_secret(public_key) for _ in range(batch_size)
            ]

            for ciphertext, original_secret in encapsulated:
                accepted_secret = kem.decap_secret(ciphertext)
                invalid_ciphertext = alter_ciphertext(ciphertext, mutation)
                rejected_secret = kem.decap_secret(invalid_ciphertext)

                if original_secret != accepted_secret:
                    valid_secret_mismatches += 1
                if original_secret == rejected_secret:
                    invalid_secret_matches += 1

    return valid_secret_mismatches, invalid_secret_matches


# Check valid decapsulation and implicit rejection before timing.
def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    settings = resolve_arguments(parser, args)

    algorithm = algorithm_name(settings.level)
    if algorithm not in oqs.get_enabled_kem_mechanisms():
        parser.error(
            f"{algorithm} is not enabled in this liboqs build; "
            "run check_liboqs.py to inspect enabled algorithms"
        )

    valid_failures, invalid_matches = verify(
        algorithm,
        settings.batches,
        settings.batch_size,
        settings.mutation,
        settings.debug,
    )
    print(f"Valid-secret mismatches: {valid_failures}")
    print(f"Invalid ciphertexts returning the original secret: {invalid_matches}")

    if valid_failures or invalid_matches:
        return 1

    print(f"{algorithm} correctness verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
