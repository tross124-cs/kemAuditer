"""Shared command-line parameter-set and workload definitions."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from configuration import (
    MUTATION_METHODS,
    PARAMETER_LEVELS,
    HarnessConfiguration,
    resolve_configuration,
)

def add_parameter_set_argument(parser: argparse.ArgumentParser) -> None:
    """Add the ML-KEM parameter-set CLI option."""
    parser.add_argument(
        "--level",
        choices=PARAMETER_LEVELS,
        default=None,
        help="ML-KEM parameter set to use",
    )


def add_workload_arguments(parser: argparse.ArgumentParser) -> None:
    """Add N (batches) and B (ciphertexts per batch) CLI options."""
    parser.add_argument(
        "--batches",
        type=int,
        default=None,
        help="number of batches (N)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=None,
        help="ciphertexts per batch (B)",
    )


def add_mutation_argument(parser: argparse.ArgumentParser) -> None:
    """Add the invalid-ciphertext mutation method CLI option."""
    parser.add_argument(
        "--mutation",
        choices=MUTATION_METHODS,
        default=None,
        help="invalid-ciphertext mutation method",
    )


def resolve_arguments(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> HarnessConfiguration:
    """Resolve defaults and validate all CLI configuration values."""
    try:
        return resolve_configuration(
            level=args.level,
            mutation=args.mutation,
            batches=args.batches,
            batch_size=args.batch_size,
        )
    except ValueError as error:
        parser.error(str(error))


def algorithm_name(level: str) -> str:
    """Convert a numeric level to the liboqs algorithm name."""
    return f"ML-KEM-{level}"
