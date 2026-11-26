"""Write unprocessed liboqs timing samples to JSON."""

import json
from pathlib import Path


def write_timing_results(
    output_path: Path,
    algorithm: str,
    batches: int,
    batch_size: int,
    mutation: str,
    timings: dict[str, list[float]],
) -> None:
    results = {
        "algorithm": algorithm,
        "mutation": mutation,
        "N": batches,
        "B": batch_size,
        **timings,
    }

    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(results, output_file, indent=2)
        output_file.write("\n")
