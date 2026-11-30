"""Build the pq-crystals Kyber reference harness, verify correctness, then time it."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
KYBER_SOURCE = HARNESS_DIR.parents[1] / "pq-crystals" / "kyber"
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="Kyber parameter set (default: config.json)")
    parser.add_argument(
        "--mutation",
        choices=MUTATIONS,
        help="invalid-ciphertext mutation (default: config.json)",
    )
    parser.add_argument("--batches", type=int, help="number of batches (N)")
    parser.add_argument("--batch-size", type=int, help="ciphertexts per batch (B)")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    mutation = args.mutation or defaults.mutation
    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")
    if not (KYBER_SOURCE / "ref" / "api.h").is_file():
        parser.error(
            f"pq-crystals/kyber reference sources not found at {KYBER_SOURCE}. "
            "Check out pq-crystals/kyber at the repository root."
        )

    build_result = run_command(
        [
            "nmake",
            "/f",
            "Makefile.Microsoft_nmake",
            f"LEVEL={level}",
            f"N={batches}",
            f"B={batch_size}",
            f"MUTATION={mutation}",
        ]
    )
    if build_result:
        return build_result

    executable = HARNESS_DIR / f"kem-auditer-{level}-n{batches}-b{batch_size}-{mutation}.exe"
    arguments = [
        "--mutation",
        mutation,
        "--batches",
        str(batches),
        "--batch-size",
        str(batch_size),
    ]
    if defaults.verify_correctness:
        correctness_result = run_command(
            [str(executable), "--correctness", *arguments]
        )
        if correctness_result:
            return correctness_result
    return run_command([str(executable), *arguments])


if __name__ == "__main__":
    raise SystemExit(main())
