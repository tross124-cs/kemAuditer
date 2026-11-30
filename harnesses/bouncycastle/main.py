"""Build the Bouncy Castle harness, verify correctness, then collect timings."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration


LEVELS = ("512", "768", "1024")
MUTATIONS = ("first-bit", "last-bit", "random-bits")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="ML-KEM level (default: config.json)")
    parser.add_argument(
        "--mutation",
        choices=MUTATIONS,
        help="invalid-ciphertext mutation (default: config.json)",
    )
    parser.add_argument("--batches", type=int, help="number of batches (N)")
    parser.add_argument("--batch-size", type=int, help="ciphertexts per batch (B)")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    mutation = args.mutation or defaults.mutation
    batches = args.batches if args.batches is not None else defaults.batches
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batches < 1 or batch_size < 1:
        parser.error("--batches and --batch-size must be positive")

    command = [
        "mvn",
        "-q",
        "-DskipTests",
        "compile",
        "exec:java",
        "-Dexec.mainClass=com.kemauditer.BouncyCastleHarness",
        "-Dexec.args="
        + f"--level {level} --mutation {mutation} --batches {batches} --batch-size {batch_size}",
    ]
    try:
        return subprocess.run(
            command,
            cwd=HARNESS_DIR,
            check=False,
            shell=sys.platform == "win32",
        ).returncode
    except OSError as error:
        print(f"Could not run Maven: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
