# Go standard-library ML-KEM harness

Run the entry point from this directory:

```powershell
python main.py --level 768 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds the harness, runs correctness, and starts timing only if
correctness passes. Unspecified settings come from the repository-root
`config.json`; CLI values override the shared defaults. Go 1.24 or newer is
required.

This harness uses only Go's standard-library `crypto/mlkem` package. That API
currently provides ML-KEM-768 and ML-KEM-1024, but not ML-KEM-512; selecting
512 is rejected with a clear error. For all supported levels, the harness
supports `first-bit`, `last-bit`, and `random-bits` mutations and uses the
same mutation for correctness and timing.

The timing run warms up valid and mutated decapsulation, randomizes which
ciphertext set is measured first in each batch, and records raw per-batch
timings under `results/`. JSON uses the standardized `datetime`, `algorithm`,
`library`, `level`, `mutation`, `N`, `B`, `verify_correctness`, `valid`, and
`invalid` fields.
`datetime` is a UTC ISO 8601 timestamp. Filenames include the library, level,
mutation, N, and B.
