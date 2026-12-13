"""Run one sequential, randomly weighted sample batch at a time."""

import argparse
import json
import math
import random
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent
HARNESS_ROOT = ROOT_DIR / "harnesses"
sys.path.insert(0, str(HARNESS_ROOT))

from configuration import load_configuration
from sample_results import RESULT_MARKER, SAMPLES


LEVELS = ("512", "768", "1024")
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
LIBRARY_NAMES = {
    "PQClean": "PQClean",
    "libcrux": "libcrux",
    "liboqs": "liboqs",
    "mlkem-native": "mlkem-native",
    "aws-lc": "aws-lc",
    "bouncycastle": "bouncycastle",
    "ml-kem-C++": "itzmeanjan/ml-kem",
    "pq-crystals": "pq-crystals-kyber",
    "kyber-k2so": "kyber-k2so",
    "RustCrypto": "RustCrypto",
    "stdlib": "stdlib",
    "circl": "circl",
    "wolfSSL": "wolfSSL",
}
RESULT_FLUSH_INTERVAL = 100
GO_HARNESSES = frozenset(("kyber-k2so", "stdlib", "circl"))
C_DELAY_HARNESSES = frozenset(
    ("PQClean", "PQClean2", "aws-lc", "mlkem-native", "pq-crystals", "wolfSSL")
)
# Add harness keys from HARNESS_LEVELS here to exclude them from every run.
# The runner combines this list with the Go harnesses when
# disable_go_harnesses is enabled, without adding duplicate names. Exclusions
# are validated against HARNESS_LEVELS before the experiment starts.
EXCLUDED_HARNESSES: list[str] = [
    "PQClean",
    "libcrux",
    "liboqs",
    "aws-lc",
    "bouncycastle",
    "ml-kem-C++",
    "pq-crystals",
    "kyber-k2so",
    "RustCrypto",
    "stdlib",
    "circl",
    "wolfSSL",
]
WORKER_READY_MARKER = "KEMAUDITER_WORKER_READY=1"


def build_matrix(
    batches: int,
    batch_size: int,
    excluded_harnesses: list[str] | None = None,
) -> list[dict]:
    excluded = set(
        EXCLUDED_HARNESSES if excluded_harnesses is None else excluded_harnesses
    )
    matrix = []
    for harness, levels in HARNESS_LEVELS.items():
        if harness in excluded:
            continue
        harness_dir = HARNESS_ROOT / harness
        algorithm_base = "Kyber" if harness == "pq-crystals" else "ML-KEM"
        library_slug = LIBRARY_NAMES[harness].lower().replace("/", "-")
        for level in levels:
            algorithm = f"{algorithm_base}{level}" if harness == "pq-crystals" else f"{algorithm_base}-{level}"
            algorithm_slug = f"kyber-{level}" if harness == "pq-crystals" else f"ml-kem-{level}"
            result_path = (
                harness_dir
                / "results"
                / f"timing_results_{library_slug}_{algorithm_slug}_n{batches}_b{batch_size}.json"
            )
            matrix.append(
                {
                    "harness": harness,
                    "harness_dir": harness_dir,
                    "level": level,
                    "algorithm": algorithm,
                    "library": LIBRARY_NAMES[harness],
                    "result_path": result_path,
                    "remaining": {sample: batches for sample in SAMPLES},
                    "values": {sample: [] for sample in SAMPLES},
                    "pending_flush": 0,
                }
            )
    return matrix


def make_result_template(
    entry: dict,
    batches: int,
    batch_size: int,
    verify_correctness: bool,
    delay_ms: int,
    c_delay_us: int,
) -> dict:
    delay, delay_unit = (
        (c_delay_us, "us")
        if entry["harness"] in C_DELAY_HARNESSES
        else (delay_ms, "ms")
    )
    return {
        "datetime": datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "algorithm": entry["algorithm"],
        "library": entry["library"],
        "level": int(entry["level"]),
        "N": batches,
        "B": batch_size,
        "verify_correctness": verify_correctness,
        "delay": delay,
        "delay_unit": delay_unit,
        **{sample: [] for sample in SAMPLES},
    }


def write_result(path: Path, result: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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
            json.dump(result, file, indent=2)
            file.write("\n")
        temporary_path.replace(path)
    except OSError:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
        raise


def run_command(command: list[str], working_directory: Path) -> int:
    try:
        return subprocess.run(command, cwd=working_directory, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


def build_harnesses(matrix: list[dict], batch_size: int) -> bool:
    for index, entry in enumerate(matrix, start=1):
        command = [
            sys.executable,
            str(entry["harness_dir"] / "main.py"),
            "--level",
            entry["level"],
            "--batch-size",
            str(batch_size),
            "--build-only",
        ]
        print(
            f"[build {index}/{len(matrix)}] {entry['harness']} "
            f"{entry['algorithm']}",
            flush=True,
        )
        if run_command(command, entry["harness_dir"]) != 0:
            print(f"Build failed: {entry['harness']} {entry['algorithm']}", file=sys.stderr)
            return False
    return True


def start_workers(matrix: list[dict], batch_size: int) -> dict[int, subprocess.Popen]:
    workers = {}
    try:
        for index, entry in enumerate(matrix):
            command = [
                sys.executable,
                str(entry["harness_dir"] / "main.py"),
                "--level",
                entry["level"],
                "--batch-size",
                str(batch_size),
                "--worker",
                "--skip-build",
            ]
            worker = subprocess.Popen(
                command,
                cwd=entry["harness_dir"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            workers[index] = worker
        for index, worker in workers.items():
            if worker.stdout is None:
                raise RuntimeError(
                    f"Worker output pipe was not created for {matrix[index]['harness']}."
                )
            while True:
                line = worker.stdout.readline()
                if line == "":
                    raise RuntimeError(
                        f"Worker stopped before preparing its initial batch for "
                        f"{matrix[index]['harness']} {matrix[index]['algorithm']} "
                        f"(exit code {worker.poll()})."
                    )
                line = line.rstrip("\r\n")
                if line == WORKER_READY_MARKER:
                    break
                if line:
                    print(line, flush=True)
    except (OSError, RuntimeError):
        stop_workers(workers)
        raise
    return workers


def stop_workers(workers: dict[int, subprocess.Popen]) -> None:
    for worker in workers.values():
        if worker.stdin is not None and not worker.stdin.closed:
            worker.stdin.close()
    for worker in workers.values():
        try:
            worker.wait(timeout=10)
        except subprocess.TimeoutExpired:
            worker.terminate()
            worker.wait()


def read_sample_timing(worker: subprocess.Popen, label: str) -> float:
    if worker.stdin is None or worker.stdout is None:
        raise RuntimeError(f"Worker pipes were not created for {label}.")
    worker.stdin.write(label + "\n")
    worker.stdin.flush()
    while True:
        line = worker.stdout.readline()
        if line == "":
            return_code = worker.poll()
            raise RuntimeError(
                f"Worker stopped before returning a timing for {label} "
                f"(exit code {return_code})."
            )
        line = line.rstrip("\r\n")
        if line.startswith(RESULT_MARKER):
            try:
                timing = float(line[len(RESULT_MARKER) :])
            except ValueError as error:
                raise RuntimeError(f"Worker returned an invalid timing: {line}") from error
            if not math.isfinite(timing):
                raise RuntimeError(f"Worker returned a non-finite timing: {line}")
            # The worker emits the result only after preparing its next batch.
            return timing
        if line:
            print(line, flush=True)


def run_schedule(
    matrix: list[dict],
    workers: dict[int, subprocess.Popen],
    total_runs: int,
) -> None:
    remaining = [
        (entry_index, sample)
        for entry_index, entry in enumerate(matrix)
        for sample in SAMPLES
    ]
    for run_number in range(1, total_runs + 1):
        weights = [
            matrix[index]["remaining"][sample]
            for index, sample in remaining
        ]
        selected_position = random.choices(range(len(remaining)), weights=weights, k=1)[0]
        entry_index, sample = remaining[selected_position]
        entry = matrix[entry_index]
        timing = read_sample_timing(workers[entry_index], sample)
        entry["values"][sample].append(timing)
        entry["remaining"][sample] -= 1
        entry["pending_flush"] += 1

        if entry["pending_flush"] >= RESULT_FLUSH_INTERVAL:
            for sample_name in SAMPLES:
                entry["result"][sample_name] = entry["values"][sample_name]
            write_result(entry["result_path"], entry["result"])
            entry["pending_flush"] = 0

        if run_number % 1000 == 0 or run_number == total_runs:
            print(f"[{run_number}/{total_runs}] completed", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batches", type=int, help="override config.json N")
    parser.add_argument("--batch-size", type=int, help="override config.json B")
    parser.add_argument("--dry-run", action="store_true", help="show the run size without building")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
    except ValueError as error:
        parser.error(str(error))

    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    # Apply manual exclusions first, then optionally extend them with Go harnesses.
    excluded_harnesses = list(dict.fromkeys(EXCLUDED_HARNESSES))
    if defaults.disable_go_harnesses:
        for harness in sorted(GO_HARNESSES):
            if harness not in excluded_harnesses:
                excluded_harnesses.append(harness)
    unknown_harnesses = set(excluded_harnesses) - set(HARNESS_LEVELS)
    if unknown_harnesses:
        parser.error(
            "unknown harnesses in EXCLUDED_HARNESSES: "
            + ", ".join(sorted(unknown_harnesses))
        )
    if excluded_harnesses:
        print("Excluding harnesses: " + ", ".join(excluded_harnesses))
    matrix = build_matrix(
        batches,
        batch_size,
        excluded_harnesses,
    )
    total_runs = sum(len(entry["remaining"]) for entry in matrix) * batches
    print(
        f"Prepared {len(matrix)} result files and {total_runs} sequential "
        f"one-batch runs ({len(matrix) * len(SAMPLES)} independent streams)."
    )
    # A dry run ends after planning; it does not check output paths or build harnesses.
    if args.dry_run:
        return 0

    existing = [entry["result_path"] for entry in matrix if entry["result_path"].exists()]
    if existing:
        parser.error(
            "Refusing to overwrite existing result files; archive or move them first: "
            + ", ".join(str(path) for path in existing)
        )

    # Finish every build before creating result files so a build failure leaves no empty results.
    if not build_harnesses(matrix, batch_size):
        return 1

    for entry in matrix:
        entry["result"] = make_result_template(
            entry,
            batches,
            batch_size,
            defaults.verify_correctness,
            defaults.delay,
            defaults.c_delay_us,
        )
        write_result(entry["result_path"], entry["result"])

    # Keep one worker per harness/level alive and route each scheduled sample to its worker.
    workers = start_workers(matrix, batch_size)
    try:
        run_schedule(matrix, workers, total_runs)
    except (OSError, RuntimeError) as error:
        print(f"Experiment stopped: {error}", file=sys.stderr)
        return 1
    finally:
        # Always stop workers and persist completed samples, including after a run failure.
        stop_workers(workers)
        for entry in matrix:
            for sample in SAMPLES:
                entry["result"][sample] = entry["values"][sample]
            write_result(entry["result_path"], entry["result"])

    print(f"\nAll {total_runs} sample batches completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
