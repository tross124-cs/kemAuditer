"""Build AWS-LC, verify implicit rejection, then run the timing experiment."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
AWSLC_DIR = HARNESS_DIR / "aws-lc"
AWSLC_BUILD_DIR = AWSLC_DIR / "build"
AWSLC_LIBRARY = AWSLC_BUILD_DIR / "crypto" / "crypto.lib"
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


def build_aws_lc() -> int:
    cache = AWSLC_BUILD_DIR / "CMakeCache.txt"
    if not cache.is_file():
        result = run_command(
            [
                "cmake",
                "-S",
                str(AWSLC_DIR),
                "-B",
                str(AWSLC_BUILD_DIR),
                "-G",
                "Ninja",
                "-DCMAKE_BUILD_TYPE=Release",
            ]
        )
        if result:
            return result

    result = run_command(
        [
            "cmake",
            "--build",
            str(AWSLC_BUILD_DIR),
            "--target",
            "crypto",
            "--config",
            "Release",
        ]
    )
    if result:
        return result
    if not AWSLC_LIBRARY.is_file():
        print(f"AWS-LC build did not produce {AWSLC_LIBRARY}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS)
    parser.add_argument("--batch-size", type=int)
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

    if not args.skip_build:
        aws_lc_result = build_aws_lc()
        if aws_lc_result:
            return aws_lc_result

        build_result = run_command(
            [
                "nmake",
                "/f",
                "Makefile.Microsoft_nmake",
                f"MLKEM={level}",
                "N=1",
                f"B={batch_size}",
                "MUTATION=first-bit",
            ]
        )
        if build_result:
            return build_result

    if args.build_only:
        return 0

    build_tag = f"{level}-n1-b{batch_size}-first-bit"
    executable = str(
        HARNESS_DIR
        / "build"
        / build_tag
        / "kem-auditer-aws-lc.exe"
    )
    if defaults.verify_correctness:
        correctness_result = run_command(
            [
                executable,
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
        return run_command(
            [executable, "--worker", "--batch-size", str(batch_size)]
        )
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [executable, "--sample", args.sample, "--batch-size", str(batch_size)]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return run_command(command)


if __name__ == "__main__":
    raise SystemExit(main())
