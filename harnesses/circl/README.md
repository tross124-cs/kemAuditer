# CIRCL ML-KEM harness

Run the entry point from this directory:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds the harness, runs correctness, and starts timing only if
correctness passes. Unspecified settings come from the repository-root
`config.json`; CLI values override the shared defaults. Go 1.25 or newer is
required.

The harness uses CIRCL's FIPS 203 packages under `kem/mlkem` for ML-KEM-512,
ML-KEM-768, and ML-KEM-1024. It does not use CIRCL's older Kyber APIs. The
supported invalid-ciphertext mutations are `first-bit`, `last-bit`, and
`random-bits`; the same selected mutation is used for correctness and timing.

The timing run warms up valid and mutated decapsulation, randomizes which
ciphertext set is measured first in each batch, and records raw per-batch
timings under `results/`. JSON uses the standardized `datetime`, `algorithm`,
`library`, `level`, `mutation`, `N`, `B`, `verify_correctness`, `valid`, and
`invalid` fields.
`datetime` is a UTC ISO 8601 timestamp. Filenames include the library, level,
mutation, N, and B.
