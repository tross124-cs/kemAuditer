# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default parameter-set level, mutation,
number of batches (`batches` / N), and ciphertexts per batch (`batch_size` / B)
for the PQClean, Libcrux, liboqs, mlkem-native, AWS-LC, Bouncy Castle,
itzmeanjan/ml-kem C++, pq-crystals Kyber, Kyber-K2SO, RustCrypto, Go stdlib,
CIRCL, and wolfSSL harnesses. Runtime CLI flags override environment
variables, which override the JSON defaults. Set `debug` to `true` to print
the current correctness and timing batch number as each batch begins; it
defaults to `false`. `KEMAUDITER_DEBUG` can override the JSON setting.
Set `verify_correctness` to `false` to skip pre-timing correctness checks; it
defaults to `true`, and `KEMAUDITER_VERIFY_CORRECTNESS` can override it. Each
timing result records the setting in its `verify_correctness` JSON field.

The compiled harnesses also support build-time defaults through
`KEMAUDITER_LEVEL`, `KEMAUDITER_MUTATION`, `KEMAUDITER_BATCHES`, and
`KEMAUDITER_BATCH_SIZE`. PQClean, mlkem-native, and AWS-LC accept NMAKE
variables `MLKEM`, `N`, `B`, and `MUTATION`; Libcrux reads the same environment
variables in its build script. liboqs, Bouncy Castle, itzmeanjan/ml-kem C++,
Kyber-K2SO, Go stdlib, and CIRCL are runtime-configured harnesses. Go stdlib
supports only ML-KEM-768 and ML-KEM-1024 because `crypto/mlkem` does not expose
the 512 parameter set.

Each harness writes standardized raw timing JSON files to its own `results/`
directory, with filenames that distinguish the library, level, mutation, N,
and B. Every result includes a UTC ISO 8601 `datetime` timestamp and the
`verify_correctness` setting.

## Run the full harness matrix

From the repository root, run the matrix runner in a Visual Studio Developer
PowerShell:

```powershell
python run_all_harnesses.py
```

It invokes each harness's `main.py` for every supported level/mutation pair,
using N and B from `config.json` unless overridden with `--batches` and
`--batch-size`. It continues after a failed combination and returns a nonzero
exit code if any run fails. Use `--dry-run` to list the commands without
executing them. The pq-crystals entry measures the original Round 3 Kyber
reference implementation; it is not FIPS 203 ML-KEM. Go stdlib skips ML-KEM-512
because `crypto/mlkem` does not implement that parameter set.