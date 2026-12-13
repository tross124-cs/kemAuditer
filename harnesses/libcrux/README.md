# Libcrux harness

Run the orchestrator from this directory:

```powershell
python main.py --level 512 --mutation random-bits --batches 100 --batch-size 100
```

`main.py` runs correctness first and starts the timing experiment only if
correctness passes. Unspecified values come from the repository-root
`config.json`. Runtime flags override the `KEMAUDITER_*` environment settings
and config defaults. For compile-time defaults, set those environment
variables before building; the build script also embeds the current
`config.json` values. The runner builds an optimized release binary for timing.

The same mutation is used for correctness and timing. Raw timing JSON is
written under `results/` using a filename that includes the library, level,
mutation, N, and B. Each file has the same metadata fields and raw `valid` and
`invalid` sample arrays as the other harnesses.

Bit positions are counted MSB-first across the ciphertext bytes:
`first-bit` flips the first byte's high bit, `last-bit` flips the final byte's
low bit, and `random-bits` XORs a non-empty random bit mask.
