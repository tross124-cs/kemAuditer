"""Run the KS test for every JSON result file produced by a harness."""

import sys
from pathlib import Path

from analysis.KS_test import run_ks_test


ROOT_DIR = Path(__file__).resolve().parent


def main() -> int:
    result_files = sorted(
        [
            *(ROOT_DIR / "harnesses").glob("*/results/*.json"),
        ]
    )
    if not result_files:
        print("No harness result JSON files found.", file=sys.stderr)
        return 1

    failures = []
    for result_file in result_files:
        try:
            p_values = run_ks_test(result_file)
        except (OSError, ValueError) as error:
            failures.append((result_file, error))
            print(f"{result_file.relative_to(ROOT_DIR)}: ERROR: {error}", file=sys.stderr)
            continue
        print(result_file.relative_to(ROOT_DIR))
        for group, p_value in p_values.items():
            print(f"valid vs {group}: p-value={p_value:.4f}")

    if failures:
        print(f"\n{len(failures)} of {len(result_files)} result file(s) failed.", file=sys.stderr)
        return 1
    print(f"\nCompleted KS tests for {len(result_files)} result file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
