"""Build the Bouncy Castle harness, verify correctness, then collect timings."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration
from sample_results import SAMPLES, run_sample_command


LEVELS = ("512", "768", "1024")
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS, help="ML-KEM level (default: config.json)")
    parser.add_argument("--batch-size", type=int, help="ciphertexts per batch (B)")
    parser.add_argument("--sample", choices=SAMPLES)
    parser.add_argument("--result-file", type=Path)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    try:
        defaults = load_configuration()
        configure_runtime_environment(defaults)
    except ValueError as error:
        parser.error(str(error))

    level = args.level or defaults.level
    batch_size = args.batch_size if args.batch_size is not None else defaults.batch_size
    if batch_size < 1:
        parser.error("--batch-size must be positive")
    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if args.build_only and (args.worker or args.sample is not None):
        parser.error("--build-only cannot be combined with sample mode")

    if args.build_only:
        command = ["mvn", "-q", "-DskipTests", "compile"]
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

    if args.result_file is not None and args.worker:
        parser.error("--result-file cannot be used with --worker")
    if not args.skip_build:
        try:
            build_result = subprocess.run(
                ["mvn", "-q", "-DskipTests", "compile"],
                cwd=HARNESS_DIR,
                check=False,
                shell=sys.platform == "win32",
            ).returncode
        except OSError as error:
            print(f"Could not run Maven: {error}", file=sys.stderr)
            return 1
        if build_result:
            return build_result

    sample_mode = "--worker" if args.worker else "--sample " + (args.sample or "")
    command = [
        "mvn",
        "-q",
        "exec:java",
        "-Dexec.mainClass=com.kemauditer.BouncyCastleHarness",
        "-Dexec.args="
        + f"--level {level} --batch-size {batch_size} {sample_mode}",
    ]
    if not args.worker and args.sample is None:
        parser.error("provide --sample or --worker")
    try:
        if args.result_file is not None:
            return run_sample_command(
                command,
                HARNESS_DIR,
                args.result_file,
                args.sample,
                shell=sys.platform == "win32",
            )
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
