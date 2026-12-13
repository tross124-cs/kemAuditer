"""
liboqs harness entry point.

Build/run: From this directory, install the liboqs Python binding and run
`python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100`.
Use `python check_liboqs.py` first to verify the binding and enabled ML-KEM sets.
"""

import argparse
import subprocess
import sys
from pathlib import Path

import oqs

from parameters import (
    add_mutation_argument,
    add_parameter_set_argument,
    add_workload_arguments,
    resolve_arguments,
)
from configuration import configure_runtime_environment
from sample_results import SAMPLES, run_sample_command


HARNESS_DIR = Path(__file__).resolve().parent


def run_script(script: str, arguments: list[str]) -> int:
    return subprocess.run(
        [sys.executable, str(HARNESS_DIR / script), *arguments],
        cwd=HARNESS_DIR,
        check=False,
    ).returncode


# Run correctness, then run timing only after correctness passes.
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_parameter_set_argument(parser)
    add_workload_arguments(parser)
    add_mutation_argument(parser)
    parser.add_argument("--sample", choices=SAMPLES)
    parser.add_argument("--result-file", type=Path)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    settings = resolve_arguments(parser, args)
    configure_runtime_environment(settings)
    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if args.build_only and (args.worker or args.sample is not None):
        parser.error("--build-only cannot be combined with sample mode")

    algorithm = f"ML-KEM-{settings.level}"
    if algorithm not in oqs.get_enabled_kem_mechanisms():
        parser.error(
            f"{algorithm} is not enabled in this liboqs build; "
            "run check_liboqs.py to inspect enabled algorithms"
        )
    if args.build_only:
        return 0

    correctness_arguments = [
        "--level",
        settings.level,
        "--batches",
        "1",
        "--batch-size",
        str(settings.batch_size),
        "--mutation",
        "first-bit",
    ]
    if settings.verify_correctness:
        correctness_result = run_script("correctness.py", correctness_arguments)
        if correctness_result:
            return correctness_result

    experiment_arguments = [
        "--level",
        settings.level,
        "--batch-size",
        str(settings.batch_size),
    ]
    if args.worker:
        return run_script("experiment.py", [*experiment_arguments, "--worker"])
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [
        sys.executable,
        str(HARNESS_DIR / "experiment.py"),
        *experiment_arguments,
        "--sample",
        args.sample,
    ]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return subprocess.run(command, cwd=HARNESS_DIR, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
