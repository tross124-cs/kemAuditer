# Kyber-K2SO harness

Run the entry point from this directory:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds the harness, runs correctness, and starts timing only if
correctness passes. Unspecified settings come from the repository-root
`config.json`; command-line values override the shared configuration defaults.
Go 1.26 or newer is required.

The harness uses the local Kyber-K2SO checkout without modifying its source.
It supports ML-KEM-512, ML-KEM-768, and ML-KEM-1024, plus `first-bit`,
`last-bit`, and `random-bits` invalid-ciphertext mutations. The same mutation
is used for correctness and timing. The timing run warms up valid and mutated
decapsulation and randomizes which ciphertext set is timed first in each batch.

Results are raw per-batch decapsulation timings written to `results/` using
the standardized `datetime`, `algorithm`, `library`, `level`, `mutation`, `N`,
`B`, `verify_correctness`, `valid`, and `invalid` fields. `datetime` is a UTC
ISO 8601 timestamp. The filename includes the library, level, mutation, N, and
B to keep different configurations separate.
