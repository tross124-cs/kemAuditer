"""
Libcrux harness entry point.

Build/run: From this directory, run
`python main.py --level 512 --mutation random-bits --batches 100 --batch-size 100`.
The orchestrator uses `cargo run --release --locked` for consistent timing.
"""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration
from sample_results import SAMPLES, run_sample_command


LEVELS = ("512", "768", "1024")
def run_command(command: list[str]) -> int:
    try:
        return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


# Resolve configuration, run Rust correctness, then the Rust timing run.
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--level",
        choices=LEVELS,
        help="ML-KEM parameter set to use (default: config.json)",
    )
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
    batch_size = (
        args.batch_size if args.batch_size is not None else defaults.batch_size
    )
    if batch_size < 1:
        parser.error("--batch-size must be greater than zero")
    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if args.build_only and (args.worker or args.sample is not None):
        parser.error("--build-only cannot be combined with sample mode")

    if args.build_only:
        return run_command(["cargo", "build", "--release", "--locked"])

    if args.skip_build:
        executable = HARNESS_DIR / "target" / "release" / (
            "libcrux-test.exe" if sys.platform == "win32" else "libcrux-test"
        )
        if not executable.is_file():
            print(f"Libcrux executable is missing: {executable}", file=sys.stderr)
            return 1
        base_command = [str(executable), "--level", level, "--batch-size", str(batch_size)]
    else:
        base_command = [
            "cargo", "run", "--release", "--locked", "--",
            "--level", level,
            "--batch-size", str(batch_size),
        ]
    if defaults.verify_correctness:
        correctness_arguments = [
            "--level", level,
            "--mutation", "first-bit",
            "--batches", "1",
            "--batch-size", str(batch_size),
            "--correctness",
        ]
        if args.skip_build:
            correctness_command = [str(executable), *correctness_arguments]
        else:
            correctness_command = [
                "cargo", "run", "--release", "--locked", "--", *correctness_arguments
            ]
        correctness_result = run_command(correctness_command)
        if correctness_result:
            return correctness_result

    if args.worker:
        return run_command([*base_command, "--worker"])
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [*base_command, "--sample", args.sample]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return run_command(command)


if __name__ == "__main__":
    raise SystemExit(main())
