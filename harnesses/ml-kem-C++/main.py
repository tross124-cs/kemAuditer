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
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration
from sample_results import SAMPLES, run_sample_command


def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="ML-KEM level (default: config.json)")
    parser.add_argument("--batch-size", type=int, help="ciphertexts per batch (B)")
    parser.add_argument("--sample", choices=SAMPLES)
    parser.add_argument("--result-file", type=Path)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batch_size < 1:
        parser.error("--batch-size must be positive")
    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if args.build_only and (args.worker or args.sample is not None):
        parser.error("--build-only cannot be combined with sample mode")
    if not (ML_KEM_SOURCE / "CMakeLists.txt").is_file():
        parser.error(
            f"itzmeanjan/ml-kem sources not found at {ML_KEM_SOURCE}. "
            "Check out the repository at the workspace root."
        )

    if not args.skip_build:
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
    if args.build_only:
        return 0

    executable = BUILD_DIR / "bin" / f"{TARGET_NAME}.exe"
    if defaults.verify_correctness:
        correctness_result = run_command(
            [
                str(executable),
                "--level",
                level,
                "--mutation",
                "first-bit",
                "--batches",
                "1",
                "--batch-size",
                str(batch_size),
                "--correctness",
            ]
        )
        if correctness_result:
            return correctness_result
    if args.worker:
        return run_command(
            [str(executable), "--level", level, "--batch-size", str(batch_size), "--worker"]
        )
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [
        str(executable),
        "--level",
        level,
        "--sample",
        args.sample,
        "--batch-size",
        str(batch_size),
    ]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return run_command(command)


if __name__ == "__main__":
    raise SystemExit(main())
