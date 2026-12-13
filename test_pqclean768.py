"""Run the interleaved PQClean ML-KEM-768 measurement workflow."""

import argparse
import sys

import run_all_harnesses as runner


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batches", type=int, help="override config.json N")
    parser.add_argument("--batch-size", type=int, help="override config.json B")
    parser.add_argument("--dry-run", action="store_true", help="show the run size without building")
    args = parser.parse_args()

    try:
        defaults = runner.load_configuration()
    except ValueError as error:
        parser.error(str(error))

    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    matrix = [
        entry
        for entry in runner.build_matrix(batches, batch_size)
        if entry["harness"] == "PQClean" and entry["level"] == "768"
    ]
    total_runs = sum(len(entry["remaining"]) for entry in matrix) * batches
    print(
        f"Prepared {len(matrix)} result file and {total_runs} sequential "
        f"one-batch runs ({len(matrix) * len(runner.SAMPLES)} independent streams)."
    )
    if args.dry_run:
        return 0

    existing = [entry["result_path"] for entry in matrix if entry["result_path"].exists()]
    if existing:
        parser.error(
            "Refusing to overwrite existing result files; archive or move them first: "
            + ", ".join(str(path) for path in existing)
        )

    if not runner.build_harnesses(matrix, batch_size):
        return 1

    for entry in matrix:
        entry["result"] = runner.make_result_template(
            entry,
            batches,
            batch_size,
            defaults.verify_correctness,
            defaults.delay,
            defaults.c_delay_us,
        )
        runner.write_result(entry["result_path"], entry["result"])

    workers = runner.start_workers(matrix, batch_size)
    try:
        runner.run_schedule(matrix, workers, total_runs)
    except (OSError, RuntimeError) as error:
        print(f"Experiment stopped: {error}", file=sys.stderr)
        return 1
    finally:
        runner.stop_workers(workers)
        for entry in matrix:
            for sample in runner.SAMPLES:
                entry["result"][sample] = entry["values"][sample]
            runner.write_result(entry["result_path"], entry["result"])

    print(f"\nAll {total_runs} sample batches completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
