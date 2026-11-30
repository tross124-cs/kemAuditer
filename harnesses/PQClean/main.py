"""
PQClean harness entry point.

Build/run: From this directory in a Visual Studio Developer PowerShell, run
`python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100`.
The orchestrator invokes NMAKE, runs correctness, and starts timing if it passes.
"""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


def run_command(command: list[str]) -> int:
    return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--level",
        choices=LEVELS,
        help="ML-KEM parameter set to use (default: config.json)",
    )
    parser.add_argument(
        "--mutation",
        choices=MUTATIONS,
        help="invalid-ciphertext mutation method (default: config.json)",
    )
    parser.add_argument("--batches", type=int, help="number of batches (N)")
    parser.add_argument(
        "--batch-size",
        type=int,
        help="ciphertexts per batch (B)",
    )
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    mutation = args.mutation or defaults.mutation
    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = (
        args.batch_size if args.batch_size is not None else defaults.batch_size
    )
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be greater than zero")

    build_result = run_command(
        [
            "nmake",
            "/f",
            "Makefile.Microsoft_nmake",
            f"MLKEM={level}",
            f"N={batches}",
            f"B={batch_size}",
            f"MUTATION={mutation}",
        ]
    )
    if build_result:
        return build_result

    executable = str(
        HARNESS_DIR
        / f"kem-auditer-{level}-n{batches}-b{batch_size}-{mutation}.exe"
    )
    if defaults.verify_correctness:
        correctness_result = run_command(
            [
                executable,
                "--correctness",
                "--mutation",
                mutation,
                "--batches",
                str(batches),
                "--batch-size",
                str(batch_size),
            ]
        )
        if correctness_result:
            return correctness_result

    return run_command(
        [
            executable,
            "--mutation",
            mutation,
            "--batches",
            str(batches),
            "--batch-size",
            str(batch_size),
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
