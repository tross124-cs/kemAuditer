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


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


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
    parser.add_argument("--mutation", choices=MUTATIONS)
    parser.add_argument("--batches", type=int)
    parser.add_argument("--batch-size", type=int)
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

    aws_lc_result = build_aws_lc()
    if aws_lc_result:
        return aws_lc_result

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

    build_tag = f"{level}-n{batches}-b{batch_size}-{mutation}"
    executable = str(
        HARNESS_DIR
        / "build"
        / build_tag
        / "kem-auditer-aws-lc.exe"
    )
    shared_arguments = [
        "--mutation",
        mutation,
        "--batches",
        str(batches),
        "--batch-size",
        str(batch_size),
    ]

    if defaults.verify_correctness:
        correctness_result = run_command(
            [executable, "--correctness", *shared_arguments]
        )
        if correctness_result:
            return correctness_result

    return run_command([executable, *shared_arguments])


if __name__ == "__main__":
    raise SystemExit(main())
