"""Write a LaTeX table of archived delay-experiment KS-test results."""

import argparse
from pathlib import Path
from typing import Any

from archive_results_table import (
    LIBRARY_ORDER,
    SAMPLES,
    _format_p_value,
    _is_incomplete,
    _latex_escape,
    _measurement_values,
    _read_result,
    _result_level,
)


LEVELS = ("512", "768", "1024")


def build_latex_table(archive_dir: Path) -> str:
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
    selected_results: dict[tuple[str, str], dict[str, Any]] = {}
    sample_counts: dict[str, set[tuple[int, int]]] = {
        level: set() for level in LEVELS
    }

    for path in result_files:
        results = _read_result(path)
        level = _result_level(path, results)
        if level not in LEVELS:
            continue

        library = path.parent.parent.name
        key = (library, level)
        if key in selected_results:
            raise ValueError(
                f"Multiple complete result files found for {library} at level {level}."
            )
        selected_results[key] = results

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
            raise ValueError(
                f"{library} ML-KEM-{level} results must contain positive integer N and B values."
            )
        sample_counts[level].add((batches, batch_size))

    if not selected_results:
        raise ValueError(f"No complete ML-KEM result files found in {archive_dir}.")

    for level, counts in sample_counts.items():
        if len(counts) > 1:
            raise ValueError(
                f"Result files for ML-KEM-{level} do not share the same N and B values."
            )

    rows = []
    for library in sorted(
        libraries,
        key=lambda name: (
            LIBRARY_ORDER.index(name) if name in LIBRARY_ORDER else len(LIBRARY_ORDER),
            name.casefold(),
        ),
    ):
        for level in LEVELS:
            results = selected_results.get((library, level))
            p_values = []
            statistics = []
            for sample, _ in SAMPLES:
                if results is None:
                    p_values.append("--")
                    statistics.append("--")
                    continue

                p_value, statistic = _measurement_values(results, sample)
                formatted_p = _format_p_value(p_value)
                if p_value < 0.05:
                    formatted_p = rf"\mathbf{{{formatted_p}}}"
                p_values.append(f"${formatted_p}$")
                statistics.append(f"$({statistic:.4f})$")

            escaped_label = _latex_escape(f"{library}-{level}")
            rows.append(f"{escaped_label} & " + " & ".join(p_values) + r" \\")
            rows.append(" & " + " & ".join(statistics) + r" \\")

    level_descriptions = []
    for level in LEVELS:
        counts = sample_counts[level]
        if counts:
            batches, batch_size = next(iter(counts))
            level_descriptions.append(
                f"ML-KEM-{level} ($N={batches}$, $B={batch_size}$)"
            )
        else:
            level_descriptions.append(f"ML-KEM-{level} (no complete results)")

    header = "Harness & " + " & ".join(label for _, label in SAMPLES) + r" \\"
    caption = (
        "Two-sided Kolmogorov--Smirnov test results for archived delay experiments "
        "across "
        + "; ".join(level_descriptions)
        + ". Harness names are suffixed with the parameter level. P-values compare "
        "valid versus mutated ciphertext timings and are followed by test statistic "
        "$D$ in parentheses on the next row; p-values below 0.05 are bolded, and "
        "values below 0.0001 are shown as $<0.0001$."
    )
    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        rf"\caption{{{caption}}}",
        r"\vspace{0.5em}",
        r"\label{tab:delay-ks-results}",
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
    parser.add_argument(
        "archive_dir",
        type=Path,
        help="directory containing archived delay-experiment results",
    )
    args = parser.parse_args()

    try:
        table = build_latex_table(args.archive_dir)
        output_path = args.archive_dir / "delay_results_table.txt"
        output_path.write_text(table, encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
