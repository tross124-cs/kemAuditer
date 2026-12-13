"""Run the randomized multi-level experiment using only the wolfSSL harness."""

import argparse
import json
import math
import os
import random
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import load_configuration
from sample_results import RESULT_MARKER, SAMPLES

from main import (
    BUILD_DIR,
    WOLFSSL_BUILD_DIR,
    WOLFSSL_DIR,
    build_harness,
    build_wolfssl,
    run_command,
)


LEVELS = ("512", "768", "1024")
LIBRARY = "wolfSSL"
FLUSH_INTERVAL = 100
READY_MARKER = "KEMAUDITER_WORKER_READY=1"


def positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def build_worker(library: Path, level: str) -> Path | None:
    build_dir = BUILD_DIR / "scheduled-worker" / level
    build_dir.mkdir(parents=True, exist_ok=True)
    executable = build_dir / "wolfssl-scheduled-worker.exe"
    source_files = [
        str(HARNESS_DIR / "worker_experiment.c"),
        str(HARNESS_DIR / "kem.c"),
        str(HARNESS_DIR / "mutation.c"),
        str(HARNESS_DIR / "randombytes.c"),
    ]

    if library.suffix.lower() == ".lib":
        command = [
            "cl",
            "/nologo",
            "/O2",
            "/W4",
            "/WX",
            "/MD",
            f"/I{WOLFSSL_BUILD_DIR}",
            f"/I{WOLFSSL_DIR}",
            f"/DMLK_CONFIG_PARAMETER_SET={level}",
            f"/Fo{str(build_dir)}\\",
            *source_files,
            str(library),
            "ws2_32.lib",
            "crypt32.lib",
            "advapi32.lib",
            "bcrypt.lib",
            f"/Fe:{executable}",
        ]
    elif library.suffix.lower() == ".a":
        command = [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-D__USE_MINGW_ANSI_STDIO=1",
            "-I",
            str(WOLFSSL_BUILD_DIR),
            "-I",
            str(WOLFSSL_DIR),
            f"-DMLK_CONFIG_PARAMETER_SET={level}",
            *source_files,
            str(library),
            "-lws2_32",
            "-lcrypt32",
            "-ladvapi32",
            "-o",
            str(executable),
        ]
    else:
        print(f"Unsupported wolfSSL static library: {library}", file=sys.stderr)
        return None

    if run_command(command, HARNESS_DIR) != 0:
        return None
    if not executable.is_file():
        print(f"Compiler did not produce {executable}", file=sys.stderr)
        return None
    return executable


def make_result_template(
    level: str,
    batches: int,
    batch_size: int,
    verify: bool,
    delay_us: int,
) -> dict:
    return {
        "datetime": datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "algorithm": f"ML-KEM-{level}",
        "library": LIBRARY,
        "level": int(level),
        "N": batches,
        "B": batch_size,
        "verify_correctness": verify,
        "delay": delay_us,
        "delay_unit": "us",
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


def build_matrix(
    levels: tuple[str, ...],
    batches: int,
    batch_size: int,
    results_dir: Path,
) -> list[dict]:
    entries = []
    for level in levels:
        entries.append(
            {
                "level": level,
                "algorithm": f"ML-KEM-{level}",
                "result_path": results_dir
                / f"timing_results_wolfssl_ml-kem-{level}_n{batches}_b{batch_size}.json",
                "remaining": {sample: batches for sample in SAMPLES},
                "values": {sample: [] for sample in SAMPLES},
                "pending_flush": 0,
            }
        )
    return entries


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


def start_workers(
    entries: list[dict],
    executables: dict[str, Path],
    batch_size: int,
) -> dict[int, subprocess.Popen]:
    workers: dict[int, subprocess.Popen] = {}
    try:
        for index, entry in enumerate(entries):
            worker = subprocess.Popen(
                [
                    str(executables[entry["level"]]),
                    "--worker",
                    "--batch-size",
                    str(batch_size),
                ],
                cwd=HARNESS_DIR,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            workers[index] = worker

        for index, worker in workers.items():
            if worker.stdout is None:
                raise RuntimeError(f"Worker pipe was not created for {entries[index]['level']}.")
            line = worker.stdout.readline().rstrip("\r\n")
            if line != READY_MARKER:
                raise RuntimeError(
                    f"wolfSSL ML-KEM-{entries[index]['level']} worker failed to prepare "
                    f"its initial batch (exit code {worker.poll()})."
                )
    except (OSError, RuntimeError):
        stop_workers(workers)
        raise
    return workers


def read_sample_timing(worker: subprocess.Popen, sample: str) -> float:
    if worker.stdin is None or worker.stdout is None:
        raise RuntimeError("Worker input/output pipes were not created.")
    worker.stdin.write(sample + "\n")
    worker.stdin.flush()
    while True:
        line = worker.stdout.readline()
        if line == "":
            raise RuntimeError(
                f"Worker stopped before returning a timing for {sample} "
                f"(exit code {worker.poll()})."
            )
        line = line.rstrip("\r\n")
        if line.startswith(RESULT_MARKER):
            try:
                timing = float(line[len(RESULT_MARKER) :])
            except ValueError as error:
                raise RuntimeError(f"Worker returned an invalid timing: {line}") from error
            if not math.isfinite(timing) or timing < 0:
                raise RuntimeError(f"Worker returned an invalid timing: {line}")
            return timing
        if line:
            print(line, flush=True)


def run_schedule(
    entries: list[dict],
    workers: dict[int, subprocess.Popen],
    batches: int,
) -> None:
    remaining = [
        (entry_index, sample)
        for entry_index, entry in enumerate(entries)
        for sample in SAMPLES
    ]
    total_runs = len(entries) * len(SAMPLES) * batches
    for run_number in range(1, total_runs + 1):
        weights = [entries[index]["remaining"][sample] for index, sample in remaining]
        selected_position = random.choices(
            range(len(remaining)),
            weights=weights,
            k=1,
        )[0]
        entry_index, sample = remaining[selected_position]
        entry = entries[entry_index]
        timing = read_sample_timing(workers[entry_index], sample)
        entry["values"][sample].append(timing)
        entry["remaining"][sample] -= 1
        entry["pending_flush"] += 1

        if entry["pending_flush"] >= FLUSH_INTERVAL:
            for sample_name in SAMPLES:
                entry["result"][sample_name] = entry["values"][sample_name]
            write_result(entry["result_path"], entry["result"])
            entry["pending_flush"] = 0

        if run_number % 1000 == 0 or run_number == total_runs:
            print(f"[{run_number}/{total_runs}] completed", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="run one level (default: all levels)")
    parser.add_argument("--batches", type=positive_integer, help="override config.json N")
    parser.add_argument("--batch-size", type=positive_integer, help="override config.json B")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show planned result files and sample requests without building",
    )
    parser.add_argument(
        "--wolfssl-library",
        type=Path,
        help="use an existing wolfSSL static library instead of building it",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=HARNESS_DIR / "results",
        help="result directory (default: wolfSSL/results)",
    )
    args = parser.parse_args()

    try:
        defaults = load_configuration()
    except ValueError as error:
        parser.error(str(error))
    os.environ["KEMAUDITER_C_DELAY_US"] = str(defaults.c_delay_us)

    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    levels = (args.level,) if args.level else LEVELS
    results_dir = args.results_dir.resolve()
    entries = build_matrix(levels, batches, batch_size, results_dir)
    total_runs = len(entries) * len(SAMPLES) * batches
    print(
        f"Prepared {len(entries)} wolfSSL result files and {total_runs} sequential "
        f"one-batch requests ({len(entries) * len(SAMPLES)} independent streams)."
    )
    if args.dry_run:
        for entry in entries:
            print(f"  {entry['result_path']}")
        return 0

    existing = [entry["result_path"] for entry in entries if entry["result_path"].exists()]
    if existing:
        parser.error(
            "Refusing to overwrite existing result files: "
            + ", ".join(str(path) for path in existing)
        )

    if args.wolfssl_library is None:
        library = build_wolfssl()
        if library is None:
            return 1
    else:
        library = args.wolfssl_library.resolve()
        if not library.is_file():
            parser.error(f"wolfSSL library not found: {library}")

    executables = {}
    for level in levels:
        if defaults.verify_correctness:
            correctness_executable = build_harness(
                library,
                level,
                defaults.mutation,
                1,
                batch_size,
            )
            if correctness_executable is None:
                return 1
            correctness_result = run_command(
                [
                    str(correctness_executable),
                    "--correctness",
                    "--mutation",
                    defaults.mutation,
                    "--batches",
                    "1",
                    "--batch-size",
                    str(batch_size),
                ],
                HARNESS_DIR,
            )
            if correctness_result:
                return correctness_result

        executable = build_worker(library, level)
        if executable is None:
            return 1
        executables[level] = executable

    for entry in entries:
        entry["result"] = make_result_template(
            entry["level"],
            batches,
            batch_size,
            defaults.verify_correctness,
            defaults.c_delay_us,
        )
        write_result(entry["result_path"], entry["result"])

    workers: dict[int, subprocess.Popen] = {}
    try:
        workers = start_workers(entries, executables, batch_size)
        run_schedule(entries, workers, batches)
    except (OSError, RuntimeError) as error:
        print(f"Experiment stopped: {error}", file=sys.stderr)
        return 1
    finally:
        stop_workers(workers)
        for entry in entries:
            for sample in SAMPLES:
                entry["result"][sample] = entry["values"][sample]
            write_result(entry["result_path"], entry["result"])

    print(f"\nAll {total_runs} wolfSSL sample batches completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
