"""Build the stdlib ML-KEM harness, verify correctness, then collect timings."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


LEVELS = ("768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="ML-KEM level (default: config.json)")
    parser.add_argument("--mutation", choices=MUTATIONS, help="invalid-ciphertext mutation (default: config.json)")
    parser.add_argument("--batches", type=int, help="number of batches (N)")
    parser.add_argument("--batch-size", type=int, help="ciphertexts per batch (B)")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    if level not in LEVELS:
        parser.error("Go crypto/mlkem supports ML-KEM-768 and ML-KEM-1024 only; select one with --level or config.json")
    mutation = args.mutation or defaults.mutation
    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    build_dir = HARNESS_DIR / "build"
    executable = build_dir / ("kem-auditer-stdlib.exe" if sys.platform == "win32" else "kem-auditer-stdlib")
    build_dir.mkdir(exist_ok=True)
    build_result = run_command(["go", "build", "-o", str(executable), "."])
    if build_result:
        return build_result

    shared_arguments = [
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
        correctness_result = run_command(
            [str(executable), *shared_arguments, "--correctness"]
        )
        if correctness_result:
            return correctness_result

    return run_command([str(executable), *shared_arguments])


if __name__ == "__main__":
    raise SystemExit(main())
