# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default ML-KEM level, mutation,
number of batches (`batches` / N), and ciphertexts per batch (`batch_size` / B)
for the PQClean, Libcrux, liboqs, mlkem-native, and AWS-LC harnesses. Runtime CLI flags
override environment overrides, which override the JSON defaults.

The compiled harnesses also support build-time defaults through
`KEMAUDITER_LEVEL`, `KEMAUDITER_MUTATION`, `KEMAUDITER_BATCHES`, and
`KEMAUDITER_BATCH_SIZE`. PQClean, mlkem-native, and AWS-LC accept NMAKE
variables `MLKEM`, `N`, `B`, and `MUTATION`; Libcrux reads the same environment
variables in its build script. liboqs is a Python harness, so its settings are
runtime-only.
Each harness writes standardized raw timing JSON files to its own `results/`
directory, with filenames that distinguish the library, level, mutation, N,
and B.