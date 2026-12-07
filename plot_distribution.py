"""Display empirical CDF or histogram curves for all timing samples in a results JSON."""

import argparse
import json
import math
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import ks_2samp


SAMPLES = (
    ("valid", "Valid"),
    ("invalid-first-bit", "Invalid (first bit)"),
    ("invalid-last-bit", "Invalid (last bit)"),
    ("invalid-random-bits", "Invalid (random bits)"),
)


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
        help="plot empirical CDFs (default) or unsmoothed histogram PDFs",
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
        samples = {
            sample_name: _trim_outliers(_read_sample(results, sample_name))
            for sample_name, _ in SAMPLES
        }
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))

    ks_statistics = {
        sample_name: ks_2samp(samples["valid"], samples[sample_name]).statistic
        for sample_name, _ in SAMPLES
        if sample_name != "valid"
    }

    def legend_label(sample_name: str, label: str) -> str:
        if sample_name == "valid":
            return label
        return f"{label} (KS D={ks_statistics[sample_name]:.4f})"

    title = " ".join(
        str(value)
        for value in (results.get("library"), results.get("algorithm"))
        if value is not None
    )

    figure, axis = plt.subplots()
    if args.plot == "cdf":
        for sample_name, label in SAMPLES:
            axis.ecdf(
                samples[sample_name],
                label=legend_label(sample_name, label),
            )
        axis.set_ylabel("Cumulative probability")
        axis.set_ylim(0, 1)
    else:
        bin_edges = np.histogram_bin_edges(
            np.concatenate([samples[sample_name] for sample_name, _ in SAMPLES]),
            bins="auto",
        )
        for sample_name, label in SAMPLES:
            axis.hist(
                samples[sample_name],
                bins=bin_edges,
                density=True,
                histtype="step",
                label=legend_label(sample_name, label),
            )
        axis.set_ylabel("Probability density")
        axis.set_ylim(bottom=0)

    axis.set_xlabel("Time per ciphertext (nanoseconds)")
    axis.set_title(f"{title or args.results_file.name} - {args.plot.upper()}")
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
