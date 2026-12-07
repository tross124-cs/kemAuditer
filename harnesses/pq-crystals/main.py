"""Build the pq-crystals Kyber reference harness, verify correctness, then time it."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
KYBER_SOURCE = HARNESS_DIR.parents[1] / "pq-crystals" / "kyber"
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="Kyber parameter set (default: config.json)")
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
    if not (KYBER_SOURCE / "ref" / "api.h").is_file():
        parser.error(
            f"pq-crystals/kyber reference sources not found at {KYBER_SOURCE}. "
            "Check out pq-crystals/kyber at the repository root."
        )

    if not args.skip_build:
        build_result = run_command(
            [
                "nmake",
                "/f",
                "Makefile.Microsoft_nmake",
                f"LEVEL={level}",
                "N=1",
                f"B={batch_size}",
                "MUTATION=first-bit",
            ]
        )
        if build_result:
            return build_result
    if args.build_only:
        return 0

    executable = HARNESS_DIR / f"kem-auditer-{level}-n1-b{batch_size}-first-bit.exe"
    if defaults.verify_correctness:
        correctness_result = run_command(
            [
                str(executable),
                "--correctness",
                "--mutation",
                "first-bit",
                "--batches",
                "1",
                "--batch-size",
                str(batch_size),
            ]
        )
        if correctness_result:
            return correctness_result
    if args.worker:
        return run_command([str(executable), "--worker", "--batch-size", str(batch_size)])
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [str(executable), "--sample", args.sample, "--batch-size", str(batch_size)]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return run_command(command)


if __name__ == "__main__":
    raise SystemExit(main())
