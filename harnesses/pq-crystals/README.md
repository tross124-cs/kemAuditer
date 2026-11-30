# pq-crystals Kyber harness

This harness builds the official `pq-crystals/kyber` reference implementation
from the repository-root `pq-crystals/kyber` checkout. It measures the Round 3
Kyber implementation, not FIPS 203 ML-KEM; the two algorithms are not
interchangeable.

Run it from this directory in a Visual Studio Developer PowerShell:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

The source checkout must be present at `../../pq-crystals/kyber`; Java/Go are
not needed. `main.py` builds the reference C sources with NMAKE, verifies
valid-secret recovery and implicit rejection, then collects timings.
Unspecified settings come from the repository-root `config.json`; CLI values
override the shared defaults. The available parameter sets are 512, 768, and
1024, with `first-bit`, `last-bit`, and `random-bits` invalid-ciphertext
mutations.

Timing warms up valid and mutated decapsulation, randomizes which ciphertext
set is measured first in each batch, and records raw per-batch timings under
`results/`. JSON uses the shared `datetime`, `algorithm`, `library`, `level`,
`mutation`, `N`, `B`, `verify_correctness`, `valid`, and `invalid` fields.
`datetime` is a UTC ISO 8601 timestamp.
