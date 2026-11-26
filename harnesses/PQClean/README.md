# PQClean harness

Run the orchestrator from this directory in a Visual Studio Developer
PowerShell:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` builds the selected parameter set, runs correctness, and starts the
timing experiment only if correctness passes. Unspecified values come from the
repository-root `config.json`. Runtime flags override the `KEMAUDITER_*`
environment settings and config defaults.

Compile-time settings can also be given directly to NMAKE:

```powershell
nmake /f Makefile.Microsoft_nmake MLKEM=768 N=100 B=100 MUTATION=random-bits
```

The selected mutation is used for correctness and timing. Raw timing JSON is
written under `results/` using a filename that includes the library, level,
mutation, N, and B. Each file has the same metadata fields and raw `valid` and
`invalid` sample arrays as the other harnesses.

Bit positions are counted MSB-first across the ciphertext bytes:
`first-bit` flips the first byte's high bit, `last-bit` flips the final byte's
low bit, and `random-bits` XORs a non-empty random bit mask.
