# RustCrypto ML-KEM harness

From this directory, run:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

The runner builds an optimized release binary, executes correctness checks,
and only starts the experiment if correctness passes. Unspecified values use
the repository-root `config.json`; environment variables beginning with
`KEMAUDITER_` override those build-time defaults, and command-line arguments
override both.

To run either mode directly:

```powershell
cargo run --release --locked -- --level 768 --mutation random-bits --batches 100 --batch-size 100 --correctness
cargo run --release --locked -- --level 768 --mutation random-bits --batches 100 --batch-size 100
```

Timing output is written to `results/` as JSON with the shared metadata fields,
including a UTC ISO 8601 `datetime` timestamp, and raw `valid`/`invalid`
arrays. Each sample is the average decapsulation time for one batch in
floating-point nanoseconds per ciphertext.

Mutation modes count bits MSB-first: `first-bit` flips the high bit of the
first byte, `last-bit` flips the low bit of the final byte, and `random-bits`
XORs a non-empty random mask across the ciphertext.
