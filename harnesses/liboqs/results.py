"""Write unprocessed liboqs timing samples to JSON."""

import json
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
) -> None:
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
        **timings,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(results, output_file, indent=2)
        output_file.write("\n")
