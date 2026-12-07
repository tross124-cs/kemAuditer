"""Shared result helpers for one-sample harness invocations."""

import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path


SAMPLES = (
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
)
RESULT_MARKER = "KEMAUDITER_SAMPLE_RESULT="


def append_sample_timing(results_path: Path, sample: str, timing: float) -> None:
    if sample not in SAMPLES:
        raise ValueError(f"Unsupported sample {sample!r}.")
    if not math.isfinite(timing):
        raise ValueError("Sample timing must be finite.")

    with results_path.open("r", encoding="utf-8") as file:
        results = json.load(file)
    if not isinstance(results, dict):
        raise ValueError(f"{results_path} must contain a JSON object.")

    values = results.get(sample)
    if not isinstance(values, list):
        raise ValueError(f"{results_path} is missing the '{sample}' array.")
    values.append(timing)

    results_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=results_path.parent,
            prefix=results_path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            json.dump(results, file, indent=2)
            file.write("\n")
        os.replace(temporary_path, results_path)
    except OSError:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
        raise


def run_sample_command(
    command: list[str],
    working_directory: Path,
    results_path: Path,
    sample: str,
    *,
    shell: bool = False,
) -> int:
    try:
        completed = subprocess.run(
            command,
            cwd=working_directory,
            check=False,
            capture_output=True,
            text=True,
            shell=shell,
        )
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1

    if completed.stdout:
        print(completed.stdout, end="")
    if completed.stderr:
        print(completed.stderr, end="", file=sys.stderr)
    if completed.returncode != 0:
        return completed.returncode

    values = [
        line.partition("=")[2].strip()
        for line in completed.stdout.splitlines()
        if line.startswith(RESULT_MARKER)
    ]
    if len(values) != 1:
        print(
            f"Expected one {RESULT_MARKER} timing from {command[0]}, "
            f"received {len(values)}.",
            file=sys.stderr,
        )
        return 1
    try:
        timing = float(values[0])
        append_sample_timing(results_path, sample, timing)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Could not append sample result: {error}", file=sys.stderr)
        return 1

    return 0
