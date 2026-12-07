"""Run unpaired Welch two-sided t-tests on valid and invalid timings."""

import argparse
import json
import math
import sys
from pathlib import Path

from scipy.stats import ttest_ind

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from analysis.KS_test import read_timings


def run_independent_t_tests(results_file: str | Path) -> dict[str, float]:
    """Compare valid timings independently against each available invalid group."""
    with Path(results_file).open("r", encoding="utf-8") as file:
        results = json.load(file)

    valid_timings = read_timings(results, "valid")
    invalid_groups = [
        key
        for key in ("invalid-first-bit", "invalid-last-bit", "invalid-random-bits", "invalid")
        if key in results
    ]
    if not invalid_groups:
        raise ValueError("Result JSON must contain at least one invalid timing array.")
    if len(valid_timings) < 2:
        raise ValueError("Welch's t-test requires at least two valid timings.")

    p_values = {}
    for group in invalid_groups:
        invalid_timings = read_timings(results, group)
        if len(invalid_timings) < 2:
            raise ValueError(f"Welch's t-test requires at least two '{group}' timings.")
        p_value = float(ttest_ind(valid_timings, invalid_timings, equal_var=False).pvalue)
        if not math.isfinite(p_value):
            raise ValueError(f"Welch's t-test is undefined for the '{group}' timings.")
        p_values[group] = p_value
    return p_values


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results_file",
        type=Path,
        help="path to a harness timing results JSON file",
    )
    args = parser.parse_args()

    try:
        p_values = run_independent_t_tests(args.results_file)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))

    for group, p_value in p_values.items():
        print(f"valid vs {group}: p-value={p_value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
