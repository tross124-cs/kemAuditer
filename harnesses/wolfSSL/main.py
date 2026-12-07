"""Build wolfSSL and the harness, verify correctness, then measure decapsulation."""

import argparse
import subprocess
import sys
from pathlib import Path


HARNESS_DIR = Path(__file__).resolve().parent
WOLFSSL_DIR = HARNESS_DIR / "wolfssl"
BUILD_DIR = HARNESS_DIR / "build"
WOLFSSL_BUILD_DIR = BUILD_DIR / "wolfssl-library"
WOLFSSL_ARCHIVE_DIR = WOLFSSL_BUILD_DIR / "lib"
sys.path.insert(0, str(HARNESS_DIR.parent))

from configuration import configure_runtime_environment, load_configuration
from sample_results import SAMPLES, run_sample_command


LEVELS = ("512", "768", "1024")


# Run a command and report launch failures as a nonzero result.
def run_command(command: list[str], cwd: Path = HARNESS_DIR) -> int:
    try:
        return subprocess.run(command, cwd=cwd, check=False).returncode
    except OSError as error:
        print(f"Could not run {command[0]}: {error}", file=sys.stderr)
        return 1


# Configure wolfSSL with ML-KEM and return its static library path.
def build_wolfssl() -> Path | None:
    if not (WOLFSSL_DIR / "CMakeLists.txt").is_file():
        print(
            f"wolfSSL source checkout is missing at {WOLFSSL_DIR}",
            file=sys.stderr,
        )
        return None

    configure_result = run_command(
        [
            "cmake",
            "-S",
            str(WOLFSSL_DIR),
            "-B",
            str(WOLFSSL_BUILD_DIR),
            "-G",
            "Ninja",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY=" + str(WOLFSSL_ARCHIVE_DIR),
            "-DBUILD_SHARED_LIBS=OFF",
            "-DWOLFSSL_MLKEM=yes",
            "-DWOLFSSL_BUILD_OUT_OF_TREE=yes",
            "-DWOLFSSL_CRYPT_TESTS=no",
        ]
    )
    if configure_result:
        return None

    build_result = run_command(
        [
            "cmake",
            "--build",
            str(WOLFSSL_BUILD_DIR),
            "--target",
            "wolfssl",
            "--config",
            "Release",
        ]
    )
    if build_result:
        return None

    libraries = list(WOLFSSL_BUILD_DIR.rglob("wolfssl.lib"))
    libraries.extend(WOLFSSL_BUILD_DIR.rglob("libwolfssl.a"))
    if len(libraries) != 1:
        print(
            "Expected one static wolfSSL library after build, found "
            f"{len(libraries)}.",
            file=sys.stderr,
        )
        return None
    return libraries[0]


# Build the harness with the compiler family used for wolfSSL.
def build_harness(
    library: Path,
    level: str,
    mutation: str,
    batches: int,
    batch_size: int,
) -> Path | None:
    build_tag = f"{level}-n{batches}-b{batch_size}-{mutation}"
    build_dir = BUILD_DIR / build_tag
    executable = build_dir / "kem-auditer-wolfssl.exe"
    build_dir.mkdir(parents=True, exist_ok=True)

    if library.suffix.lower() == ".lib":
        build_result = run_command(
            [
                "nmake",
                "/f",
                "Makefile.Microsoft_nmake",
                f"MLKEM={level}",
                f"N={batches}",
                f"B={batch_size}",
                f"MUTATION={mutation}",
                f"WOLFSSL_LIB={library}",
            ]
        )
    elif library.suffix.lower() == ".a":
        build_result = run_command(
            [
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
                f"-DN_BATCHES={batches}",
                f"-DCIPHERTEXTS_PER_BATCH={batch_size}",
                f'-DDEFAULT_MUTATION="{mutation}"',
                "main.c",
                "kem.c",
                "correctness.c",
                "experiment.c",
                "export.c",
                "mutation.c",
                "randombytes.c",
                str(library),
                "-lws2_32",
                "-lcrypt32",
                "-ladvapi32",
                "-o",
                str(executable),
            ]
        )
    else:
        print(
            f"Unsupported wolfSSL library format: {library}",
            file=sys.stderr,
        )
        return None

    if build_result:
        return None
    if not executable.is_file():
        print(f"Harness build did not produce {executable}", file=sys.stderr)
        return None
    return executable


# Resolve options, build both components, then run correctness before timing.
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=LEVELS)
    parser.add_argument("--batch-size", type=int)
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
    batch_size = (
        args.batch_size if args.batch_size is not None else defaults.batch_size
    )
    if batch_size < 1:
        parser.error("--batch-size must be greater than zero")
    if args.worker and args.sample is not None:
        parser.error("--worker cannot be combined with --sample")
    if args.build_only and (args.worker or args.sample is not None):
        parser.error("--build-only cannot be combined with sample mode")

    if args.skip_build:
        library_paths = list(WOLFSSL_BUILD_DIR.rglob("wolfssl.lib"))
        library_paths.extend(WOLFSSL_BUILD_DIR.rglob("libwolfssl.a"))
        if len(library_paths) != 1:
            print("Expected one previously built wolfSSL static library.", file=sys.stderr)
            return 1
        wolfssl_library = library_paths[0]
    else:
        wolfssl_library = build_wolfssl()
        if wolfssl_library is None:
            return 1

    if args.skip_build:
        executable = BUILD_DIR / f"{level}-n1-b{batch_size}-first-bit" / "kem-auditer-wolfssl.exe"
        if not executable.is_file():
            print(f"Harness executable is missing: {executable}", file=sys.stderr)
            return 1
    else:
        executable = build_harness(
            wolfssl_library, level, "first-bit", 1, batch_size
        )
        if executable is None:
            return 1
    if args.build_only:
        return 0

    if defaults.verify_correctness:
        correctness_result = run_command(
            [
                str(executable),
                "--correctness",
                "--mutation",
                "first-bit",
                "--batches",
                "1",
                "--batch-size",
                str(batch_size),
            ]
        )
        if correctness_result:
            return correctness_result

    if args.worker:
        from run_wolfssl_harness import build_worker

        worker_executable = build_worker(wolfssl_library, level)
        if worker_executable is None:
            return 1
        return run_command(
            [
                str(worker_executable),
                "--worker",
                "--batch-size",
                str(batch_size),
            ]
        )
    if args.sample is None:
        parser.error("provide --sample or --worker")
    command = [str(executable), "--sample", args.sample, "--batch-size", str(batch_size)]
    if args.result_file is not None:
        return run_sample_command(command, HARNESS_DIR, args.result_file, args.sample)
    return run_command(command)


if __name__ == "__main__":
    raise SystemExit(main())