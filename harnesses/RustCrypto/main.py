"""Build RustCrypto, verify implicit rejection, then measure decapsulation."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


# Run a child process from the RustCrypto harness directory.
def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


# Parse workload options and run correctness before timing.
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="ML-KEM level (default: config.json)")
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
    batch_size = (
        args.batch_size if args.batch_size is not None else defaults.batch_size
    )
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    base_command = [
        "cargo",
        "run",
        "--locked",
        "--",
        "--level",
        level,
        "--mutation",
        mutation,
        "--batches",
        str(batches),
        "--batch-size",
        str(batch_size),
    ]
    if defaults.verify_correctness:
        correctness_result = run_command([*base_command, "--correctness"])
        if correctness_result:
            return correctness_result

    return run_command(base_command)


if __name__ == "__main__":
    raise SystemExit(main())
