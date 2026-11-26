# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default ML-KEM level, mutation,
number of batches (`batches` / N), and ciphertexts per batch (`batch_size` / B)
for the PQClean, Libcrux, liboqs, mlkem-native, AWS-LC, Kyber-K2SO, Go stdlib,
and CIRCL harnesses. Runtime CLI flags override environment variables, which
override the JSON defaults.

The compiled harnesses also support build-time defaults through
`KEMAUDITER_LEVEL`, `KEMAUDITER_MUTATION`, `KEMAUDITER_BATCHES`, and
`KEMAUDITER_BATCH_SIZE`. PQClean, mlkem-native, and AWS-LC accept NMAKE
variables `MLKEM`, `N`, `B`, and `MUTATION`; Libcrux reads the same environment
variables in its build script. liboqs, Kyber-K2SO, Go stdlib, and CIRCL are
runtime-configured harnesses. Go stdlib supports only ML-KEM-768 and ML-KEM-1024
because `crypto/mlkem` does not expose the 512 parameter set.

Each harness writes standardized raw timing JSON files to its own `results/`
directory, with filenames that distinguish the library, level, mutation, N,
and B.