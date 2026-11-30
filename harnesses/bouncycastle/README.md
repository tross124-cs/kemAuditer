# Bouncy Castle ML-KEM harness

Run the entry point from this directory:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds and runs the Java harness with Maven, verifies valid-secret
recovery and implicit rejection, then collects timings. Unspecified settings
come from the repository-root `config.json`; CLI values override the shared
defaults. Java 17 and Maven are required.

The harness uses Bouncy Castle's FIPS 203 ML-KEM implementation for parameter
sets 512, 768, and 1024. Supported invalid-ciphertext mutations are `first-bit`,
`last-bit`, and `random-bits`. The same selected mutation is used for
correctness and timing.

Timing warms up valid and mutated decapsulation, randomizes which ciphertext
set is measured first in each batch, and records raw per-batch timings under
`results/`. JSON uses the standardized `datetime`, `algorithm`, `library`,
`level`, `mutation`, `N`, `B`, `verify_correctness`, `valid`, and `invalid`
fields. `datetime` is a UTC ISO 8601 timestamp. Filenames include the library,
level, mutation, N, and B.
