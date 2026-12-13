"""Apply a Holm-Bonferroni correction to archived KS-test p-values."""

import argparse
import json
import math
import os
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_ARCHIVE_DIR = ROOT_DIR / "archive"
ADJUSTED_P_VALUE_KEY = "holm_adjusted_p_value"
ALPHA = 0.05


def holm_adjust(p_values: list[float]) -> list[float]:
    """Return Holm-adjusted p-values in their original order."""
    if not p_values:
        raise ValueError("At least one p-value is required for Holm correction.")

    order = sorted(range(len(p_values)), key=p_values.__getitem__)
    adjusted = [0.0] * len(p_values)
    previous_adjusted = 0.0
    test_count = len(p_values)
    for rank, index in enumerate(order):
        candidate = min(1.0, (test_count - rank) * p_values[index])
        previous_adjusted = max(previous_adjusted, candidate)
        adjusted[index] = previous_adjusted
    return adjusted


def find_result_files(archive_dirs: list[Path]) -> list[Path]:
    """Find result JSONs recursively in the supplied archive directories."""
    result_files = set()
    for archive_dir in archive_dirs:
        resolved_dir = archive_dir.resolve()
        if not resolved_dir.is_dir():
            raise ValueError(f"Archive directory does not exist: {archive_dir}")

        candidates = {
            path.resolve()
            for path in resolved_dir.rglob("*.json")
            if path.parent.name == "results"
        }
        if not candidates:
            raise ValueError(f"No result JSON files found in {archive_dir}.")
        result_files.update(candidates)
    return sorted(result_files)


def analyze_raw_document(document: dict) -> dict:
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from run_all_analyses import build_analysis

    return build_analysis(document)


def load_document_and_analysis(result_file: Path) -> tuple[dict, dict]:
    try:
        with result_file.open("r", encoding="utf-8") as file:
            document = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read {result_file}: {error}") from error
    if not isinstance(document, dict):
        raise ValueError(f"{result_file} must contain a JSON object.")

    analysis = document.get("analysis")
    if analysis is None:
        try:
            analysis = analyze_raw_document(document)
        except ValueError as error:
            raise ValueError(
                f"{result_file} has no analysis mapping and could not be analyzed: "
                f"{error}"
            ) from error
        document["analysis"] = analysis
    elif not isinstance(analysis, dict):
        raise ValueError(f"{result_file} analysis must be an object.")
    tests = analysis.get("tests")
    if not isinstance(tests, dict) or not tests:
        raise ValueError(f"{result_file} has no analysis tests mapping.")
    return document, analysis


def collect_p_values(
    result_files: list[Path],
) -> list[tuple[Path, str, str, float]]:
    """Collect finite p-values from every test without retaining all result data."""
    p_value_references = []

    for result_file in result_files:
        _, analysis = load_document_and_analysis(result_file)
        tests = analysis["tests"]

        for group_name, group_tests in tests.items():
            if not isinstance(group_tests, dict) or not group_tests:
                raise ValueError(
                    f"{result_file} analysis.tests[{group_name!r}] must be a non-empty object."
                )
            for test_name, test in group_tests.items():
                if test_name != "ks_2samp":
                    continue
                if not isinstance(test, dict) or "p_value" not in test:
                    raise ValueError(
                        f"{result_file} analysis.tests[{group_name!r}]"
                        f"[{test_name!r}] must contain p_value."
                    )
                p_value = test["p_value"]
                if p_value is None:
                    continue
                if isinstance(p_value, bool) or not isinstance(p_value, (int, float)):
                    raise ValueError(
                        f"{result_file} analysis.tests[{group_name!r}]"
                        f"[{test_name!r}].p_value must be numeric or null."
                    )
                try:
                    p_value = float(p_value)
                except (OverflowError, ValueError) as error:
                    raise ValueError(
                        f"{result_file} analysis.tests[{group_name!r}]"
                        f"[{test_name!r}].p_value must be finite and between 0 and 1."
                    ) from error
                if not math.isfinite(p_value) or not 0.0 <= p_value <= 1.0:
                    raise ValueError(
                        f"{result_file} analysis.tests[{group_name!r}]"
                        f"[{test_name!r}].p_value must be finite and between 0 and 1."
                    )
                p_value_references.append(
                    (result_file, group_name, test_name, p_value)
                )

    if not p_value_references:
        raise ValueError("No numeric KS-test p-values were found in the selected archives.")
    return p_value_references


def write_json_atomically(path: Path, document: dict) -> None:
    """Replace one JSON file atomically, preserving its other fields."""
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=path.parent,
            prefix=path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            json.dump(document, file, indent=2)
            file.write("\n")
        os.replace(temporary_path, path)
    except OSError:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
        raise


def display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def apply_correction(
    result_file: Path,
    family_size: int,
    adjusted_p_values: dict[tuple[Path, str, str], float],
) -> None:
    document, analysis = load_document_and_analysis(result_file)
    analysis["holm_correction"] = {
        "method": "Holm-Bonferroni",
        "test": "ks_2samp",
        "family_size": family_size,
    }
    for group_name, group_tests in analysis["tests"].items():
        for test_name, test in group_tests.items():
            if test_name != "ks_2samp":
                if isinstance(test, dict):
                    test.pop(ADJUSTED_P_VALUE_KEY, None)
                continue
            reference = (result_file, group_name, test_name)
            test[ADJUSTED_P_VALUE_KEY] = (
                None if test["p_value"] is None else adjusted_p_values[reference]
            )
    write_json_atomically(result_file, document)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "archive_dirs",
        nargs="*",
        type=Path,
        help=(
            "archive directories to correct together as one family "
            "(default: the repository archive directory)"
        ),
    )
    args = parser.parse_args()
    archive_dirs = args.archive_dirs or [DEFAULT_ARCHIVE_DIR]

    try:
        result_files = find_result_files(archive_dirs)
        p_value_references = collect_p_values(result_files)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    adjusted_p_values = holm_adjust(
        [reference[3] for reference in p_value_references]
    )
    p_values_by_test = {
        reference[:3]: adjusted
        for reference, adjusted in zip(p_value_references, adjusted_p_values)
    }

    try:
        for result_file in result_files:
            apply_correction(
                result_file,
                len(p_value_references),
                p_values_by_test,
            )
    except (OSError, ValueError) as error:
        print(f"ERROR: Could not write corrected results: {error}", file=sys.stderr)
        return 1

    print(
        f"Applied Holm-Bonferroni correction to {len(p_value_references)} KS tests "
        f"across {len(result_files)} result file(s)."
    )
    significant_count = sum(
        p_value < ALPHA for p_value in adjusted_p_values
    )
    print(
        f"Significant Holm-adjusted p-values (alpha={ALPHA}): "
        f"{significant_count}"
    )
    for result_file in result_files:
        print(display_path(result_file))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
