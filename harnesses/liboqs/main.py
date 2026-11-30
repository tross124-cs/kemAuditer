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

from parameters import (
    add_mutation_argument,
    add_parameter_set_argument,
    add_workload_arguments,
    resolve_arguments,
)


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
    parser.add_argument(
        "--output",
        type=Path,
        help="JSON filename saved inside results/ (default includes the run settings)",
    )
    args = parser.parse_args()

    settings = resolve_arguments(parser, args)
    shared_arguments = [
        "--level",
        settings.level,
        "--batches",
        str(settings.batches),
        "--batch-size",
        str(settings.batch_size),
        "--mutation",
        settings.mutation,
    ]
    if settings.verify_correctness:
        correctness_result = run_script("correctness.py", shared_arguments)
        if correctness_result:
            return correctness_result

    experiment_arguments = list(shared_arguments)
    if args.output is not None:
        experiment_arguments.extend(["--output", str(args.output)])
    return run_script("experiment.py", experiment_arguments)


if __name__ == "__main__":
    raise SystemExit(main())
