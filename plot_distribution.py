"""Display CDF or KDE curves for valid and invalid timings in a results JSON."""

import argparse
import json
import math
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import gaussian_kde


def _read_sample(results: object, sample_name: str) -> list[float]:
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


def _trim_outliers(sample: list[float]) -> list[float]:
    ordered = sorted(sample)
    tail_count = len(ordered) // 1000
    if not tail_count or tail_count * 2 >= len(ordered):
        return ordered
    return ordered[tail_count:-tail_count]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "results_file",
        type=Path,
        help="path to a harness timing results JSON file",
    )
    parser.add_argument(
        "--plot",
        choices=("cdf", "pdf"),
        default="cdf",
        help="plot an empirical CDF (default) or a KDE-based PDF",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="save the graph to this image file instead of displaying it",
    )
    args = parser.parse_args()

    try:
        with args.results_file.open("r", encoding="utf-8") as file:
            results = json.load(file)
        valid = _trim_outliers(_read_sample(results, "valid"))
        invalid = _trim_outliers(_read_sample(results, "invalid"))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))

    title = " ".join(
        str(value)
        for value in (
            results.get("library"),
            results.get("algorithm"),
            results.get("mutation"),
        )
        if value is not None
    )

    figure, axis = plt.subplots()
    if args.plot == "cdf":
        axis.ecdf(valid, label="Valid")
        axis.ecdf(invalid, label="Invalid")
        axis.set_ylabel("Cumulative probability")
        axis.set_ylim(0, 1)
    else:
        for name, sample in (("Valid", valid), ("Invalid", invalid)):
            if len(sample) < 2 or len(set(sample)) < 2:
                parser.error(
                    f"Cannot estimate the {name.lower()} PDF: at least two "
                    "distinct timings are required after outlier trimming."
                )

        x_values = np.linspace(
            min(min(valid), min(invalid)),
            max(max(valid), max(invalid)),
            512,
        )
        for name, sample in (("Valid", valid), ("Invalid", invalid)):
            try:
                density = gaussian_kde(sample)
            except (ValueError, np.linalg.LinAlgError) as error:
                parser.error(f"Cannot estimate the {name.lower()} PDF: {error}")
            axis.plot(x_values, density(x_values), label=name)
        axis.set_ylabel("Probability density")
        axis.set_ylim(bottom=0)

    axis.set_xlabel("Time per ciphertext (nanoseconds)")
    axis.set_title(
        f"{title or args.results_file.name} - {args.plot.upper()} "
        "(trimmed 0.1% from each tail)"
    )
    axis.grid(True, alpha=0.3)
    axis.legend()
    figure.tight_layout()

    if args.output is not None:
        figure.savefig(args.output)
        print(f"Saved {args.plot.upper()} graph to {args.output}")
    else:
        plt.show()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
