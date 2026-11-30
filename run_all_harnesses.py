"""Run every supported parameter-set/mutation combination for each harness."""

import argparse
import subprocess
import sys
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent
HARNESS_ROOT = ROOT_DIR / "harnesses"
# Load the same shared defaults used by each harness entry point.
sys.path.insert(0, str(HARNESS_ROOT))

from configuration import load_configuration


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")
# Go's standard-library ML-KEM API supports only levels 768 and 1024.
HARNESS_LEVELS = {
    "PQClean": LEVELS,
    "libcrux": LEVELS,
    "liboqs": LEVELS,
    "mlkem-native": LEVELS,
    "aws-lc": LEVELS,
    "bouncycastle": LEVELS,
    "ml-kem-C++": LEVELS,
    "pq-crystals": LEVELS,
    "kyber-k2so": LEVELS,
    "RustCrypto": LEVELS,
    "stdlib": ("768", "1024"),
    "circl": LEVELS,
    "wolfSSL": LEVELS,
}
HARNESS_DIRS = {
    harness: HARNESS_ROOT / harness
    for harness in HARNESS_LEVELS
}
HARNESS_DIRS["pq-crystals"] = HARNESS_ROOT / "pq-crystals"
HARNESS_ALGORITHMS = {"pq-crystals": "Kyber"}


def build_matrix(batches: int, batch_size: int) -> list[tuple[str, list[str], Path]]:
    """Build one CLI invocation per supported harness, level, and mutation."""
    matrix = []
    for harness, supported_levels in HARNESS_LEVELS.items():
        harness_dir = HARNESS_DIRS[harness]
        entry_point = harness_dir / "main.py"
        for level in LEVELS:
            if level not in supported_levels:
                for mutation in MUTATIONS:
                    print(
                        f"SKIP {harness} ML-KEM-{level} {mutation}: "
                        "Go crypto/mlkem does not support level 512."
                    )
                continue
            for mutation in MUTATIONS:
                command = [
                    sys.executable,
                    str(entry_point),
                    "--level",
                    level,
                    "--mutation",
                    mutation,
                    "--batches",
                    str(batches),
                    "--batch-size",
                    str(batch_size),
                ]
                algorithm = HARNESS_ALGORITHMS.get(harness, "ML-KEM")
                matrix.append((f"{harness} {algorithm}-{level} {mutation}", command, harness_dir))
    return matrix


def main() -> int:
    """Run the full matrix through each harness's normal main.py entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batches", type=int, help="override config.json N")
    parser.add_argument("--batch-size", type=int, help="override config.json B")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the full matrix without running the harnesses",
    )
    args = parser.parse_args()

    try:
        defaults = load_configuration()
    except ValueError as error:
        parser.error(str(error))

    # Explicit command-line workload values override the shared configuration.
    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    matrix = build_matrix(batches, batch_size)
    failures = []
    for index, (label, command, working_directory) in enumerate(matrix, start=1):
        print(f"[{index}/{len(matrix)}] RUN {label}", flush=True)
        if args.dry_run:
            print("  " + subprocess.list2cmdline(command))
            continue
        try:
            # Harness scripts use relative paths for their builds and results.
            result = subprocess.run(command, cwd=working_directory, check=False)
        except OSError as error:
            failures.append((label, str(error)))
            print(f"  FAILED to start: {error}", flush=True)
            continue
        if result.returncode != 0:
            # Keep going so one failing harness does not hide other results.
            failures.append((label, f"exit code {result.returncode}"))
            print(f"  FAILED: exit code {result.returncode}", flush=True)

    if args.dry_run:
        print(f"Dry run complete: {len(matrix)} runnable combinations.")
        return 0

    if failures:
        print(f"\nCompleted with {len(failures)} failure(s):")
        for label, reason in failures:
            print(f"  {label}: {reason}")
        return 1

    print(f"\nAll {len(matrix)} harness combinations completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
