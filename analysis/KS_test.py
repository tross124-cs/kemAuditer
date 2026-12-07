"""Run two-sample KS tests between valid timings and each invalid sample."""

import argparse
import json
import math
from pathlib import Path
from typing import List, Union

from scipy.stats import ks_2samp


def read_timings(results: object, sample_name: str) -> List[float]:
    """Validate and return one timing sample from a harness results object."""
    if not isinstance(results, dict):
        raise ValueError("The results file must contain a JSON object.")

    sample = results.get(sample_name)
    if not isinstance(sample, list) or not sample:
        raise ValueError(f"'{sample_name}' must be a non-empty array of timings.")

    timings = []
    for index, value in enumerate(sample):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"'{sample_name}[{index}]' must be a finite number.")
        try:
            timing = float(value)
        except (OverflowError, ValueError) as error:
            raise ValueError(
                f"'{sample_name}[{index}]' must be a finite number."
            ) from error
        if not math.isfinite(timing):
            raise ValueError(f"'{sample_name}[{index}]' must be a finite number.")
        timings.append(timing)
    return timings


def run_ks_test(results_file: Union[str, Path]) -> dict[str, float]:
    """Return two-sided KS-test p-values for all invalid arrays in a result."""
    with Path(results_file).open("r", encoding="utf-8") as file:
        results = json.load(file)

    valid_timings = read_timings(results, "valid")
    if not isinstance(results, dict):
        raise ValueError("The results file must contain a JSON object.")
    invalid_groups = [
        key
        for key in ("invalid-first-bit", "invalid-last-bit", "invalid-random-bits", "invalid")
        if key in results
    ]
    if not invalid_groups:
        raise ValueError("Result JSON must contain at least one invalid timing array.")
    return {
        group: float(
            ks_2samp(
                valid_timings,
                read_timings(results, group),
                alternative="two-sided",
            ).pvalue
        )
        for group in invalid_groups
    }


def main() -> int:
    """Print the p-value for the results JSON path supplied on the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_file", type=Path, help="path to a harness results JSON file")
    args = parser.parse_args()

    for group, p_value in run_ks_test(args.results_file).items():
        print(f"valid vs {group}: p-value={p_value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())