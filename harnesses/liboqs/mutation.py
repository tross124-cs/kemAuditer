"""Registry of invalid-ciphertext mutation strategies."""

import secrets
from collections.abc import Callable


def flip_first_bit(ciphertext: bytes) -> bytes:
    """Flip the most-significant bit of the first ciphertext byte."""
    if not ciphertext:
        raise ValueError("Cannot alter an empty ciphertext")

    altered = bytearray(ciphertext)
    altered[0] ^= 0x80
    return bytes(altered)


def flip_last_bit(ciphertext: bytes) -> bytes:
    """Flip the least-significant bit of the final ciphertext byte."""
    if not ciphertext:
        raise ValueError("Cannot alter an empty ciphertext")

    altered = bytearray(ciphertext)
    altered[-1] ^= 0x01
    return bytes(altered)


def flip_random_bits(ciphertext: bytes) -> bytes:
    """XOR with a non-empty cryptographically random full-length mask."""
    if not ciphertext:
        raise ValueError("Cannot alter an empty ciphertext")

    mask = secrets.token_bytes(len(ciphertext))
    while not any(mask):
        mask = secrets.token_bytes(len(ciphertext))
    return bytes(value ^ bitmask for value, bitmask in zip(ciphertext, mask))


MUTATION_STRATEGIES: dict[str, Callable[[bytes], bytes]] = {
    "first-bit": flip_first_bit,
    "last-bit": flip_last_bit,
    "random-bits": flip_random_bits,
}
MUTATION_METHODS = tuple(MUTATION_STRATEGIES)


def alter_ciphertext(ciphertext: bytes, method: str) -> bytes:
    """Apply a named mutation strategy to a copy of the ciphertext."""
    try:
        strategy = MUTATION_STRATEGIES[method]
    except KeyError as error:
        raise ValueError(f"Unsupported mutation method: {method}") from error
    return strategy(ciphertext)
