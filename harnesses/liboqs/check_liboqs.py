"""Report the liboqs version and availability of all supported ML-KEM sets."""

import oqs

from parameters import PARAMETER_LEVELS, algorithm_name


def main() -> int:
    """Print liboqs version and availability of every supported ML-KEM level."""
    enabled = set(oqs.get_enabled_kem_mechanisms())
    missing = []

    print(f"liboqs version: {oqs.oqs_version()}")
    for level in PARAMETER_LEVELS:
        algorithm = algorithm_name(level)
        available = algorithm in enabled
        print(f"{algorithm}: {'enabled' if available else 'not enabled'}")
        if not available:
            missing.append(algorithm)

    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
