# AWS-LC harness

Run the orchestrator from this directory in a Visual Studio Developer
PowerShell:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` is the entry point: it builds AWS-LC and the harness, runs the
correctness check, and only launches timing if correctness succeeds. The C
executable's `main.c` is the command-line entry point for direct runs and
accepts `--correctness`, `--mutation`, `--batches`, and `--batch-size`.

AWS-LC must be checked out in the `aws-lc/` subdirectory; CMake, Ninja, and
the Visual Studio C toolchain must be available. Unspecified settings come
from the repository root `config.json`, with CLI values taking precedence
over environment and configuration defaults.

The C harness uses AWS-LC's EVP KEM API and supports ML-KEM-512, ML-KEM-768,
and ML-KEM-1024. It warms up both decapsulation paths, randomizes whether the
valid or invalid batch is timed first, and supports `first-bit`, `last-bit`,
and `random-bits` mutations. Correctness and timing use the same selected
mutation.

Raw per-batch timing JSON is written under `results/`, with the same
`algorithm`, `library`, `level`, `mutation`, `N`, `B`, `valid`, and `invalid`
fields as the other harnesses. Filenames include the library, level, mutation,
N, and B so different settings do not overwrite each other's results.
