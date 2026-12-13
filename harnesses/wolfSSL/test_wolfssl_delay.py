"""Small-scale wolfSSL delay experiment and valid/invalid KS comparison."""

import argparse
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from scipy.stats import ks_2samp


HARNESS_DIR = Path(__file__).resolve().parent
ROOT_DIR = HARNESS_DIR.parent.parent
RUNNER = HARNESS_DIR / "run_wolfssl_harness.py"


def run_trial(delay_us: int, batches: int, batch_size: int, results_dir: Path) -> int:
    environment = os.environ.copy()
    environment["KEMAUDITER_C_DELAY_US"] = str(delay_us)
    environment["KEMAUDITER_VERIFY_CORRECTNESS"] = "0"
    command = [
        sys.executable,
        str(RUNNER),
        "--level",
        "768",
        "--batches",
        str(batches),
        "--batch-size",
        str(batch_size),
        "--results-dir",
        str(results_dir),
    ]
    return subprocess.run(
        command,
        cwd=ROOT_DIR,
        env=environment,
        check=False,
    ).returncode


def print_ks(result_file: Path) -> None:
    import json

    with result_file.open("r", encoding="utf-8") as file:
        result = json.load(file)
    valid = result["valid"]
    print(f"\n{result_file.name}")
    for group in (
        "invalid-first-bit",
        "invalid-last-bit",
        "invalid-random-bits",
    ):
        invalid = result[group]
        statistic = ks_2samp(valid, invalid, alternative="two-sided")
        print(
            f"  valid vs {group}: p={statistic.pvalue:.6g}, "
            f"KS statistic={statistic.statistic:.6g}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batches", type=int, default=20)
    parser.add_argument("--batch-size", type=int, default=1)
    parser.add_argument("--delay-us", type=int, default=1000)
    args = parser.parse_args()
    if (
        args.batches < 1
        or args.batch_size < 1
        or not 0 <= args.delay_us <= 2_147_483_647_000
    ):
        parser.error(
            "--batches and --batch-size must be positive; "
            "--delay-us must be between 0 and 2147483647000"
        )

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base_dir = (
        HARNESS_DIR
        / "results"
        / "delay-test"
        / f"n{args.batches}-b{args.batch_size}-{timestamp}"
    )
    baseline_dir = base_dir / "baseline"
    delayed_dir = base_dir / f"delayed-{args.delay_us}us"
    baseline_dir.mkdir(parents=True, exist_ok=True)
    delayed_dir.mkdir(parents=True, exist_ok=True)

    print(f"Running wolfSSL 768 baseline: N={args.batches}, B={args.batch_size}")
    if run_trial(0, args.batches, args.batch_size, baseline_dir) != 0:
        return 1

    print(f"Running wolfSSL 768 delayed-invalid: delay={args.delay_us} us")
    if run_trial(
        args.delay_us,
        args.batches,
        args.batch_size,
        delayed_dir,
    ) != 0:
        return 1

    baseline_file = next(baseline_dir.glob("*.json"))
    delayed_file = next(delayed_dir.glob("*.json"))
    print_ks(baseline_file)
    print_ks(delayed_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
