# mlkem-native harness

Run the orchestrator from this directory in a Visual Studio Developer
PowerShell:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds the selected parameter set, runs correctness, and starts the
timing experiment only if correctness passes. Unspecified values come from the
repository-root `config.json`. Runtime flags override the `KEMAUDITER_*`
environment settings and config defaults.

The harness uses the randomized public API and provides `randombytes` using
the Windows system RNG or `/dev/urandom` on POSIX. It builds the vendored
mlkem-native C sources without modifying them. Direct build-time settings are
`MLKEM=512|768|1024`, `N`, `B`, and `MUTATION=first-bit|last-bit|random-bits`;
for example:

```powershell
nmake /f Makefile.Microsoft_nmake MLKEM=768 N=100 B=100 MUTATION=random-bits
```

Both correctness and timing use the selected mutation. Raw timing JSON is
written under `results/` with the same metadata fields and raw `valid` and
`invalid` sample arrays as the other harnesses. The filename includes the
library, level, mutation, N, and B.

Mutation bit positions are MSB-first across the ciphertext bytes:
`first-bit` flips the first byte's high bit, `last-bit` flips the final byte's
low bit, and `random-bits` XORs a non-empty random bit mask.
