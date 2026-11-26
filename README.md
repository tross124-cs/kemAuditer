# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default ML-KEM level, mutation,
number of batches (`batches` / N), and ciphertexts per batch (`batch_size` / B)
for the PQClean, Libcrux, and liboqs harnesses. Runtime CLI flags override
environment overrides, which override the JSON defaults.

The compiled harnesses also support build-time defaults through
`KEMAUDITER_LEVEL`, `KEMAUDITER_MUTATION`, `KEMAUDITER_BATCHES`, and
`KEMAUDITER_BATCH_SIZE`. PQClean's NMAKE variables are `MLKEM`, `N`, `B`, and
`MUTATION`. liboqs is a Python harness, so its settings are runtime-only.