"""Run paired t-tests for every harness result file or every archived result."""

import argparse
import sys
from pathlib import Path

from analysis.paired_t_test import run_paired_t_test


ROOT_DIR = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        action="store_true",
        help="run tests on archived results instead of current harness results",
    )
    args = parser.parse_args()

    if args.archive:
        archive_dir = ROOT_DIR / "archive"
        if archive_dir.is_dir():
            result_files = sorted(
                path
                for path in archive_dir.rglob("*.json")
                if path.parent.name == "results"
            )
        else:
            result_files = []
    else:
        result_files = sorted((ROOT_DIR / "harnesses").glob("*/results/*.json"))

    if not result_files:
        location = "archived" if args.archive else "harness"
        print(f"No {location} result JSON files found.", file=sys.stderr)
        return 1

    failures = []
    for result_file in result_files:
        try:
            p_value = run_paired_t_test(result_file)
        except (OSError, ValueError) as error:
            failures.append((result_file, error))
            print(
                f"{result_file.relative_to(ROOT_DIR)}: ERROR: {error}",
                file=sys.stderr,
            )
            continue
        print(f"{result_file.relative_to(ROOT_DIR)}\np-value={p_value:.4f}")

    if failures:
        print(
            f"\n{len(failures)} of {len(result_files)} result file(s) failed.",
            file=sys.stderr,
        )
        return 1
    print(f"\nCompleted paired t-tests for {len(result_files)} result file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
