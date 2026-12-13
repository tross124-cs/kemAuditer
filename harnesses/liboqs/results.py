"""Write unprocessed liboqs timing samples to JSON."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path


# Write raw valid and invalid timing arrays plus experiment metadata.
def write_timing_results(
    output_path: Path,
    library: str,
    algorithm: str,
    level: int,
    batches: int,
    batch_size: int,
    mutation: str,
    verify_correctness: bool,
    timings: dict[str, list[float]],
    delay_ms: int | None = None,
) -> None:
    if delay_ms is None:
        delay_ms = int(os.environ.get("KEMAUDITER_DELAY", "0"))
    results = {
        "datetime": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        ),
        "algorithm": algorithm,
        "library": library,
        "level": level,
        "mutation": mutation,
        "N": batches,
        "B": batch_size,
        "verify_correctness": verify_correctness,
        "delay": delay_ms,
        "delay_unit": "ms",
        **timings,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(results, output_file, indent=2)
        output_file.write("\n")
