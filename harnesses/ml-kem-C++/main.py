"""Build the itzmeanjan/ml-kem harness, verify correctness, then collect timings."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
ML_KEM_SOURCE = HARNESS_DIR.parents[1] / "ml-kem-C++" / "ml-kem"
BUILD_DIR = HARNESS_DIR / "build"
TARGET_NAME = "kem-auditer-ml-kem-cpp"
LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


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
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")
    if not (ML_KEM_SOURCE / "CMakeLists.txt").is_file():
        parser.error(
            f"itzmeanjan/ml-kem sources not found at {ML_KEM_SOURCE}. "
            "Check out the repository at the workspace root."
        )

    configure_result = run_command(
        [
            "cmake",
            "-G",
            "MinGW Makefiles",
            "-S",
            str(HARNESS_DIR),
            "-B",
            str(BUILD_DIR),
            "-DCMAKE_BUILD_TYPE=Release",
        ]
    )
    if configure_result:
        return configure_result
    build_result = run_command(
        [
            "cmake",
            "--build",
            str(BUILD_DIR),
            "--config",
            "Release",
            "--target",
            TARGET_NAME,
        ]
    )
    if build_result:
        return build_result

    executable = BUILD_DIR / "bin" / f"{TARGET_NAME}.exe"
    arguments = [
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
        correctness_result = run_command([str(executable), *arguments, "--correctness"])
        if correctness_result:
            return correctness_result
    return run_command([str(executable), *arguments])


if __name__ == "__main__":
    raise SystemExit(main())
