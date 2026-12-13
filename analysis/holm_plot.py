"""Plot sorted KS p-values against their Holm step-down thresholds."""

import argparse
import sys
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.ticker import LogLocator


ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_ARCHIVE_DIR = ROOT_DIR / "archive"


def load_holm_helpers():
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from analysis.holm_correction import (
        ALPHA,
        collect_p_values,
        find_result_files,
    )

    return ALPHA, collect_p_values, find_result_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "archive_dirs",
        nargs="*",
        type=Path,
        help=(
            "archive directories to plot together as one family "
            "(default: the repository archive directory)"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="save the graph to this image file instead of displaying it",
    )
    args = parser.parse_args()
    archive_dirs = args.archive_dirs or [DEFAULT_ARCHIVE_DIR]

    try:
        alpha, collect_p_values, find_result_files = load_holm_helpers()
        result_files = find_result_files(archive_dirs)
        references = collect_p_values(result_files)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    sorted_p_values = sorted(reference[3] for reference in references)
    test_count = len(sorted_p_values)
    ranks = list(range(1, test_count + 1))
    thresholds = [
        alpha / (test_count - rank + 1)
        for rank in ranks
    ]

    floor = thresholds[0] / 10
    clipped_count = sum(p_value < floor for p_value in sorted_p_values)
    plotted_p_values = [max(p_value, floor) for p_value in sorted_p_values]

    figure, axis = plt.subplots(figsize=(10, 6))
    axis.plot(
        ranks,
        plotted_p_values,
        label="Raw KS p-values",
        color="#1f77b4",
        linewidth=1.5,
    )
    axis.plot(
        ranks,
        thresholds,
        label="Holm threshold",
        color="#d62728",
        linestyle="--",
        linewidth=1.5,
    )

    axis.set_yscale("log")
    axis.set_ylim(bottom=floor, top=1)
    axis.set_xlim(1, max(2, test_count))
    axis.yaxis.set_major_locator(LogLocator(base=10, numticks=5))
    axis.set_xlabel("Sorted KS-tests", fontsize=24)
    axis.set_ylabel("p-value", fontsize=24)
    axis.grid(axis="y", which="major", alpha=0.25)
    axis.tick_params(axis="both", labelsize=20)
    axis.legend(
        loc="lower right",
        bbox_to_anchor=(0.99, 0.1),
        ncol=1,
        fontsize=20,
        frameon=True,
        framealpha=1,
        facecolor="white",
        edgecolor="0.5",
    )
    if clipped_count:
        figure.text(
            0.17,
            0.015,
            f"{clipped_count} p-values below plot floor",
            fontsize=18,
            va="bottom",
        )
    figure.subplots_adjust(
        left=0.17,
        right=0.98,
        top=0.98,
        bottom=0.22,
    )

    if args.output is None:
        plt.show()
    else:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            figure.savefig(args.output, dpi=180)
        except (OSError, ValueError) as error:
            parser.error(f"Could not save plot to {args.output}: {error}")
        print(f"Saved Holm plot to {args.output}")
    plt.close(figure)
    print(f"Plotted {test_count} KS tests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
