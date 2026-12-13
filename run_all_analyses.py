"""Run statistical analyses for current or archived timing result JSON files."""

import argparse
import json
import math
import os
import statistics
import sys
import tempfile
from pathlib import Path

from scipy.stats import ks_2samp, ttest_ind

from analysis.KS_test import read_timings


ROOT_DIR = Path(__file__).resolve().parent
INVALID_GROUPS = (
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
    "invalid",
)


def build_analysis(results: object) -> dict:
    """Build distribution summaries and valid-vs-invalid KS and Welch tests."""
    valid_timings = read_timings(results, "valid")
    if not isinstance(results, dict):
        raise ValueError("The results file must contain a JSON object.")

    invalid_groups = [group for group in INVALID_GROUPS if group in results]
    if not invalid_groups:
        raise ValueError("Result JSON must contain at least one invalid timing array.")

    samples = {"valid": valid_timings}
    for group in invalid_groups:
        samples[group] = read_timings(results, group)

    distributions = {}
    valid_mean = statistics.mean(valid_timings)
    for name, timings in samples.items():
        if len(timings) < 2:
            raise ValueError(
                f"At least two '{name}' timings are required for sample standard deviation."
            )
        mean = statistics.mean(timings)
        minimum = min(timings)
        maximum = max(timings)
        distributions[name] = {
            "count": len(timings),
            "mean": mean,
            "mean_difference_from_valid": mean - valid_mean,
            "stdev": statistics.stdev(timings),
            "minimum": minimum,
            "maximum": maximum,
            "range": maximum - minimum,
        }

    tests = {}
    for group in invalid_groups:
        ks_result = ks_2samp(
            valid_timings,
            samples[group],
            alternative="two-sided",
        )
        t_result = ttest_ind(valid_timings, samples[group], equal_var=False)
        values = (
            float(ks_result.statistic),
            float(ks_result.pvalue),
            float(t_result.statistic),
            float(t_result.pvalue),
        )
        if not all(math.isfinite(value) for value in values[:2]):
            raise ValueError(f"KS test is undefined for '{group}'.")
        if all(math.isfinite(value) for value in values[2:]):
            welch_test = {
                "statistic": values[2],
                "p_value": values[3],
            }
        else:
            welch_test = {
                "statistic": None,
                "p_value": None,
                "status": (
                    "undefined: both samples have zero variance"
                    if statistics.stdev(valid_timings) == 0
                    and statistics.stdev(samples[group]) == 0
                    else "undefined: Welch's t-test returned a non-finite result"
                ),
            }
        tests[group] = {
            "ks_2samp": {
                "statistic": values[0],
                "p_value": values[1],
            },
            "welch_t_test": welch_test,
        }

    return {
        "distributions": distributions,
        "tests": tests,
    }


def write_analysis(results_file: Path) -> dict:
    """Add or replace the analysis field in one result JSON file."""
    with results_file.open("r", encoding="utf-8") as file:
        results = json.load(file)
    if not isinstance(results, dict):
        raise ValueError("The results file must contain a JSON object.")

    analysis = build_analysis(results)
    results["analysis"] = analysis

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=results_file.parent,
            prefix=results_file.name + ".",
            suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            json.dump(results, file, indent=2)
            file.write("\n")
        os.replace(temporary_path, results_file)
    except OSError:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
        raise
    return analysis


def find_result_files(archive_folder: Path | None) -> list[Path]:
    """Find current harness results or result JSONs within an archive folder."""
    if archive_folder is None:
        return sorted((ROOT_DIR / "harnesses").glob("*/results/*.json"))
    if not archive_folder.is_dir():
        raise ValueError(f"Archive folder does not exist: {archive_folder}")
    return sorted(
        path
        for path in archive_folder.rglob("*.json")
        if path.parent.name == "results"
    )


def display_path(path: Path) -> str:
    """Use repository-relative paths when possible."""
    try:
        return str(path.relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "archive_folder",
        nargs="?",
        type=Path,
        help="optional archive folder to analyze instead of current harness results",
    )
    args = parser.parse_args()

    try:
        result_files = find_result_files(args.archive_folder.resolve() if args.archive_folder else None)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if not result_files:
        location = f"archive folder {args.archive_folder}" if args.archive_folder else "harness results"
        print(f"No result JSON files found in {location}.", file=sys.stderr)
        return 1

    failures = []
    test_count = 0
    for result_file in result_files:
        label = display_path(result_file)
        try:
            analysis = write_analysis(result_file)
        except (OSError, json.JSONDecodeError, ValueError) as error:
            failures.append((result_file, error))
            print(f"{label}: ERROR: {error}", file=sys.stderr)
            continue

        print(label)
        for group, group_tests in analysis["tests"].items():
            test_count += len(group_tests)
            ks = group_tests["ks_2samp"]
            welch = group_tests["welch_t_test"]
            if welch["statistic"] is None:
                welch_summary = "Welch t=undefined ({})".format(welch["status"])
            else:
                welch_summary = (
                    f"Welch t={welch['statistic']:.6g}, "
                    f"p={welch['p_value']:.6g}"
                )
            print(
                f"  valid vs {group}: "
                f"KS D={ks['statistic']:.6g}, p={ks['p_value']:.6g}; "
                f"{welch_summary}"
            )

    if failures:
        print(
            f"\n{len(failures)} of {len(result_files)} result file(s) failed.",
            file=sys.stderr,
        )
        return 1
    print(
        f"\nCompleted {test_count} statistical tests across "
        f"{len(result_files)} result file(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
