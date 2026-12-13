"""
Load shared harness configuration.

Precedence is: explicit CLI flags, KEMAUDITER_* environment variables,
then repository-root config.json. level is 512/768/1024, mutation is
first-bit/last-bit/random-bits, batches is N, batch_size is B, debug enables
per-batch progress output, verify_correctness controls pre-run verification,
disable_go_harnesses excludes Go harnesses from run_all_harnesses.py, and
delay is milliseconds of monotonic waiting immediately before each invalid decapsulation
for non-C harnesses. c_delay_us is the corresponding C harness delay in
microseconds (up to 2147483647000, the same maximum duration).
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.json"
PARAMETER_LEVELS = ("512", "768", "1024")
MUTATION_METHODS = ("first-bit", "last-bit", "random-bits")
MAX_DELAY_MS = 2_147_483_647
MAX_C_DELAY_US = MAX_DELAY_MS * 1000


@dataclass(frozen=True)
class HarnessConfiguration:
    """Resolved values used by a harness run."""

    level: str
    mutation: str
    batches: int
    batch_size: int
    debug: bool
    verify_correctness: bool
    disable_go_harnesses: bool = False
    delay: int = 0
    c_delay_us: int = 0


def _read_config() -> dict[str, Any]:
    try:
        contents = CONFIG_PATH.read_text(encoding="utf-8")
        values = json.loads(contents)
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(
            f"Cannot load harness configuration at {CONFIG_PATH}: {error}"
        ) from error

    if not isinstance(values, dict):
        raise ValueError(
            f"Harness configuration at {CONFIG_PATH} must be a JSON object"
        )
    return values


def _positive_integer(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Configuration value {name} must be a positive integer")
    text = str(value).strip()
    if not text.isascii() or not text.isdecimal():
        raise ValueError(f"Configuration value {name} must be a positive integer")
    try:
        parsed = int(text)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Configuration value {name} must be a positive integer") from error
    if parsed < 1:
        raise ValueError(f"Configuration value {name} must be a positive integer")
    return parsed


def _nonnegative_integer(
    value: Any,
    name: str,
    maximum: int = MAX_DELAY_MS,
    unit: str = "milliseconds",
) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Configuration value {name} must be a nonnegative integer")
    text = str(value).strip()
    if not text.isascii() or not text.isdecimal():
        raise ValueError(f"Configuration value {name} must be a nonnegative integer")
    parsed = int(text)
    if parsed > maximum:
        raise ValueError(
            f"Configuration value {name} must not exceed {maximum} {unit}"
        )
    return parsed


def _boolean(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("true", "1"):
            return True
        if normalized in ("false", "0"):
            return False
    raise ValueError(f"Configuration value {name} must be a boolean")


def configure_runtime_environment(configuration: HarnessConfiguration) -> None:
    """Propagate resolved runtime settings to child harness processes."""
    os.environ["KEMAUDITER_DEBUG"] = "1" if configuration.debug else "0"
    os.environ["KEMAUDITER_VERIFY_CORRECTNESS"] = (
        "1" if configuration.verify_correctness else "0"
    )
    os.environ["KEMAUDITER_DELAY"] = str(configuration.delay)
    os.environ["KEMAUDITER_C_DELAY_US"] = str(configuration.c_delay_us)


def load_configuration() -> HarnessConfiguration:
    values = _read_config()
    level = os.environ.get("KEMAUDITER_LEVEL", str(values.get("level", "")))
    mutation = os.environ.get("KEMAUDITER_MUTATION", str(values.get("mutation", "")))
    batches_value = os.environ.get("KEMAUDITER_BATCHES", values.get("batches"))
    batch_size_value = os.environ.get("KEMAUDITER_BATCH_SIZE", values.get("batch_size"))
    debug_value = os.environ.get("KEMAUDITER_DEBUG", values.get("debug", False))
    verify_correctness_value = os.environ.get(
        "KEMAUDITER_VERIFY_CORRECTNESS",
        values.get("verify_correctness", True),
    )
    disable_go_harnesses_value = os.environ.get(
        "KEMAUDITER_DISABLE_GO_HARNESSES",
        values.get("disable_go_harnesses", False),
    )
    delay_value = os.environ.get("KEMAUDITER_DELAY", values.get("delay", 0))
    if level not in PARAMETER_LEVELS:
        raise ValueError(
            f"Configuration value level must be one of {', '.join(PARAMETER_LEVELS)}"
        )
    if mutation not in MUTATION_METHODS:
        raise ValueError(
            f"Configuration value mutation must be one of {', '.join(MUTATION_METHODS)}"
        )

    delay = _nonnegative_integer(delay_value, "delay")
    c_delay_us_value = os.environ.get(
        "KEMAUDITER_C_DELAY_US",
        values.get("c_delay_us", delay * 1000),
    )

    return HarnessConfiguration(
        level=level,
        mutation=mutation,
        batches=_positive_integer(batches_value, "batches"),
        batch_size=_positive_integer(batch_size_value, "batch_size"),
        debug=_boolean(debug_value, "debug"),
        verify_correctness=_boolean(
            verify_correctness_value,
            "verify_correctness",
        ),
        disable_go_harnesses=_boolean(
            disable_go_harnesses_value,
            "disable_go_harnesses",
        ),
        delay=delay,
        c_delay_us=_nonnegative_integer(
            c_delay_us_value,
            "c_delay_us",
            maximum=MAX_C_DELAY_US,
            unit="microseconds",
        ),
    )


def resolve_configuration(
    *,
    level: str | None = None,
    mutation: str | None = None,
    batches: int | None = None,
    batch_size: int | None = None,
) -> HarnessConfiguration:
    defaults = load_configuration()
    resolved_level = level if level is not None else defaults.level
    resolved_mutation = mutation if mutation is not None else defaults.mutation

    if resolved_level not in PARAMETER_LEVELS:
        raise ValueError(f"Unsupported ML-KEM level: {resolved_level}")
    if resolved_mutation not in MUTATION_METHODS:
        raise ValueError(f"Unsupported mutation method: {resolved_mutation}")

    return HarnessConfiguration(
        level=resolved_level,
        mutation=resolved_mutation,
        batches=_positive_integer(
            batches if batches is not None else defaults.batches,
            "batches",
        ),
        batch_size=_positive_integer(
            batch_size if batch_size is not None else defaults.batch_size,
            "batch_size",
        ),
        debug=defaults.debug,
        verify_correctness=defaults.verify_correctness,
        disable_go_harnesses=defaults.disable_go_harnesses,
        delay=defaults.delay,
        c_delay_us=defaults.c_delay_us,
    )
