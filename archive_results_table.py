"""Write a LaTeX table of archived KS-test results for one ML-KEM level."""

import argparse
import json
import math
import re
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from scipy.stats import ks_2samp

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from analysis.KS_test import read_timings


LIBRARY_ORDER = (
    "PQClean",
    "libcrux",
    "liboqs",
    "mlkem-native",
    "aws-lc",
    "bouncycastle",
    "ml-kem-C++",
    "pq-crystals",
    "kyber-k2so",
    "RustCrypto",
    "stdlib",
    "circl",
    "wolfSSL",
)
SAMPLES = (
    ("invalid-first-bit", "First-bit"),
    ("invalid-last-bit", "Last-bit"),
    ("invalid-random-bits", "Random-bits"),
)
LEVEL_IN_FILENAME = re.compile(r"(?:ml-kem|kyber)-(512|768|1024)(?:_|\.json)")


def _is_incomplete(path: Path, archive_dir: Path) -> bool:
    return any(part.casefold() == "incomplete" for part in path.relative_to(archive_dir).parts)


def _read_result(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as file:
            results = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not read {path}: {error}") from error
    if not isinstance(results, dict):
        raise ValueError(f"{path} must contain a JSON object.")
    return results


def _result_level(path: Path, results: dict[str, Any]) -> str | None:
    level = results.get("level")
    if isinstance(level, (int, str)) and str(level) in ("512", "768", "1024"):
        return str(level)
    match = LEVEL_IN_FILENAME.search(path.name)
    return match.group(1) if match else None


def _format_p_value(value: float) -> str:
    if value < 0.0001:
        return "<0.0001"
    rounded = Decimal(format(value, ".3g"))
    formatted = format(rounded, "f")
    if "." in formatted:
        formatted = formatted.rstrip("0").rstrip(".")
    return formatted


def _latex_escape(value: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(character, character) for character in value)


def _measurement_values(results: dict[str, Any], sample: str) -> tuple[float, float]:
    valid = read_timings(results, "valid")
    invalid = read_timings(results, sample)
    test = ks_2samp(valid, invalid, alternative="two-sided")
    statistic = float(test.statistic)
    p_value = float(test.pvalue)
    if not math.isfinite(statistic) or not math.isfinite(p_value):
        raise ValueError(f"KS test for '{sample}' returned a non-finite result.")
    return p_value, statistic


def build_latex_table(archive_dir: Path, level: str) -> str:
    archive_dir = archive_dir.resolve()
    if not archive_dir.is_dir():
        raise ValueError(f"Archive directory does not exist: {archive_dir}")

    result_files = sorted(
        path
        for path in archive_dir.rglob("*.json")
        if path.parent.name == "results" and not _is_incomplete(path, archive_dir)
    )
    if not result_files:
        raise ValueError(f"No complete result JSON files found in {archive_dir}.")

    libraries = {path.parent.parent.name for path in result_files}
    selected_results: dict[str, dict[str, Any]] = {}
    for path in result_files:
        results = _read_result(path)
        if _result_level(path, results) != level:
            continue

        directory = path.parent.parent.name
        if directory in selected_results:
            raise ValueError(
                f"Multiple complete result files found for {directory} at level {level}."
            )
        selected_results[directory] = results

    if not selected_results:
        raise ValueError(f"No complete result JSON files found for ML-KEM-{level}.")

    sample_counts = set()
    for library, results in selected_results.items():
        batches = results.get("N")
        batch_size = results.get("B")
        if (
            isinstance(batches, bool)
            or not isinstance(batches, int)
            or batches < 1
            or isinstance(batch_size, bool)
            or not isinstance(batch_size, int)
            or batch_size < 1
        ):
            raise ValueError(f"{library} results must contain positive integer N and B values.")
        sample_counts.add((batches, batch_size))
    if len(sample_counts) != 1:
        raise ValueError(f"Result files for ML-KEM-{level} do not share the same N and B values.")
    batches, batch_size = sample_counts.pop()

    rows = []
    for library in sorted(
        libraries,
        key=lambda name: (
            LIBRARY_ORDER.index(name) if name in LIBRARY_ORDER else len(LIBRARY_ORDER),
            name.casefold(),
        ),
    ):
        results = selected_results.get(library)
        p_values = []
        statistics = []
        for sample, _ in SAMPLES:
            if results is None:
                p_values.append("--")
                statistics.append("--")
            else:
                p_value, statistic = _measurement_values(results, sample)
                formatted_p = _format_p_value(p_value)
                if p_value < 0.05:
                    formatted_p = rf"\mathbf{{{formatted_p}}}"
                p_values.append(f"${formatted_p}$")
                statistics.append(f"$({statistic:.4f})$")
        escaped_label = _latex_escape(library)
        rows.append(f"{escaped_label} & " + " & ".join(p_values) + r" \\")
        rows.append(" & " + " & ".join(statistics) + r" \\")

    header = "Library & " + " & ".join(label for _, label in SAMPLES) + r" \\"
    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        rf"\caption{{Two-sided Kolmogorov--Smirnov test results for ML-KEM-{level} ($N={batches}$, $B={batch_size}$): valid versus mutated ciphertext timings. P-values are followed by test statistic $D$ in parentheses on the next row; p-values below 0.05 are bolded, and values below 0.0001 are shown as $<0.0001$.}}",
        r"\vspace{0.5em}",
        rf"\label{{tab:ks-results-ml-kem-{level}}}",
        r"\renewcommand{\arraystretch}{1.25}",
        r"\begin{tabular}{lccc}",
        r"\hline",
        header,
        r"\hline",
        *rows,
        r"\hline",
        r"\end{tabular}",
        r"\end{table}",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_dir", type=Path, help="directory containing archived harness results")
    parser.add_argument(
        "--level",
        required=True,
        choices=("512", "768", "1024"),
        help="ML-KEM parameter set to include",
    )
    args = parser.parse_args()

    try:
        table = build_latex_table(args.archive_dir, args.level)
        output_path = args.archive_dir / f"ks_results_table_ml-kem-{args.level}.txt"
        output_path.write_text(table, encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
