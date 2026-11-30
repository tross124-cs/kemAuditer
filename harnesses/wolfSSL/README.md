# wolfSSL harness

Run the orchestrator from this directory in PowerShell:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` configures and builds the vendored wolfSSL checkout with ML-KEM
enabled, builds the harness, verifies correctness, and starts timing only if
correctness passes. Unspecified workload settings come from the repository
root `config.json`; explicit command-line values take precedence.

The build requires CMake and Ninja, plus either GCC/MinGW or the Visual Studio
C toolchain. The runner builds the harness with the compiler family used for
the wolfSSL static library; use a Visual Studio Developer PowerShell when
building with MSVC.

The harness supports ML-KEM-512, ML-KEM-768, and ML-KEM-1024, plus
`first-bit`, `last-bit`, and `random-bits` ciphertext mutations. Correctness
and timing use the same selected mutation. The timing experiment warms up
wolfSSL, randomizes which ciphertext class is measured first, and records the
average decapsulation time per ciphertext in each batch.

Raw per-batch timing JSON is written under `results/`, with the standardized
`algorithm`, `library`, `level`, `mutation`, `N`, `B`, `valid`, and `invalid`
fields, plus a UTC ISO 8601 `datetime` timestamp. The filename includes the
library, level, mutation, batch count, and batch size.
