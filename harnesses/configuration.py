"""
Load shared harness configuration.

Precedence is: explicit CLI flags, KEMAUDITER_* environment variables,
then repository-root config.json. level is 512/768/1024, mutation is
first-bit/last-bit/random-bits, batches is N, and batch_size is B.
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.json"
PARAMETER_LEVELS = ("512", "768", "1024")
MUTATION_METHODS = ("first-bit", "last-bit", "random-bits")


@dataclass(frozen=True)
class HarnessConfiguration:
    """Resolved values used by a harness run."""

    level: str
    mutation: str
    batches: int
    batch_size: int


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


def load_configuration() -> HarnessConfiguration:
    values = _read_config()
    level = os.environ.get("KEMAUDITER_LEVEL", str(values.get("level", "")))
    mutation = os.environ.get("KEMAUDITER_MUTATION", str(values.get("mutation", "")))
    batches_value = os.environ.get("KEMAUDITER_BATCHES", values.get("batches"))
    batch_size_value = os.environ.get("KEMAUDITER_BATCH_SIZE", values.get("batch_size"))

    if level not in PARAMETER_LEVELS:
        raise ValueError(
            f"Configuration value level must be one of {', '.join(PARAMETER_LEVELS)}"
        )
    if mutation not in MUTATION_METHODS:
        raise ValueError(
            f"Configuration value mutation must be one of {', '.join(MUTATION_METHODS)}"
        )

    return HarnessConfiguration(
        level=level,
        mutation=mutation,
        batches=_positive_integer(batches_value, "batches"),
        batch_size=_positive_integer(batch_size_value, "batch_size"),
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
    )
