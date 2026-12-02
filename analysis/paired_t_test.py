"""Run a paired two-sided t-test on valid and invalid timings in a result file."""

import argparse
import json
import math
import sys
from pathlib import Path

from scipy.stats import ttest_rel

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from analysis.KS_test import read_timings


def run_paired_t_test(results_file: str | Path) -> float:
    """Return a paired t-test p-value, pairing samples by their original index."""
    with Path(results_file).open("r", encoding="utf-8") as file:
        results = json.load(file)

    valid_timings = read_timings(results, "valid")
    invalid_timings = read_timings(results, "invalid")
    if len(valid_timings) != len(invalid_timings):
        raise ValueError(
            "'valid' and 'invalid' must contain the same number of paired timings."
        )
    if len(valid_timings) < 2:
        raise ValueError("A paired t-test requires at least two timing pairs.")

    p_value = float(ttest_rel(valid_timings, invalid_timings).pvalue)
    if not math.isfinite(p_value):
        raise ValueError("The paired t-test is undefined for these timing pairs.")
    return p_value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results_file",
        type=Path,
        help="path to a harness timing results JSON file",
    )
    args = parser.parse_args()

    try:
        p_value = run_paired_t_test(args.results_file)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))

    print(p_value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
