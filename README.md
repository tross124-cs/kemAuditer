# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default ML-KEM level, batch count
(`batches` / N), ciphertexts per batch (`batch_size` / B), debug setting, and
correctness-verification setting. Set `disable_go_harnesses` to `true` to skip
the `kyber-k2so`, `stdlib`, and `circl` harnesses when running
`run_all_harnesses.py`; it defaults to `false`. Runtime CLI flags override
environment variables, which override the JSON defaults. Go stdlib supports
only levels 768 and 1024 because `crypto/mlkem` does not expose ML-KEM-512.

Each run creates one JSON file per supported harness and level. Each file
contains four independent arrays: `valid`, `invalid-first-bit`,
`invalid-last-bit`, and `invalid-random-bits`; every array receives N batches.
The metadata includes the algorithm, library, level, N, B, UTC timestamp, and
`verify_correctness` value. No `mutation` field is used.

Every batch generates its own keypair and ciphertext set for only its selected
sample category. Key generation, encapsulation, and mutation occur outside the
timed region; only decapsulation is timed. The arrays are independent samples
and are not paired by index.

## Independent t-tests

Run two-sided Welch independent-sample t-tests for every current results file
with `python run_all_t_tests.py`, or archived files with
`python run_all_t_tests.py --archive`. For each invalid array, the script
compares it with the file's `valid` array. Historical files containing a
single `invalid` array are also supported.

Run the analysis on one file with
`python analysis/independent_t_test.py <results-file>`.

Generate a LaTeX table of KS-test p-values and D statistics for one archived
parameter level with:

```powershell
python archive_results_table.py archive/<archive-folder> --level 768
```

The script writes `ks_results_table_ml-kem-<level>.txt` in the archive folder,
wrapped in a captioned LaTeX `table`. Each library spans two rows: p-values
align with the library name, with the KS statistic D in parentheses directly
below. Library labels match their archive folder names. P-values below 0.05
are bold, and values below 0.0001 are shown as `<0.0001` to keep the table
compact.
The caption includes N (batches) and B (items per batch), and the generator
checks that these values match across results for the selected level. JSON
files under any `incomplete` directory are ignored.

## Run the experiment

On Windows, use a Visual Studio Developer PowerShell so NMAKE can locate the
MSVC headers and libraries; keep MinGW-w64 available for the CMake harnesses.
From the repository root, run:

```powershell
python run_all_harnesses.py
```

The runner builds each selected harness/level and creates result files with
empty arrays, then executes batches consecutively. By default this creates 38
files and runs 152 × N one-batch executions; with `disable_go_harnesses` set,
it creates 30 files and runs 120 × N executions. At each step it randomly
selects one remaining sample stream, weighted by that stream's remaining
batch count. A worker process stays open for each selected harness/level, but
only one worker is asked to run a batch at a time. Use `--batches` and
`--batch-size` to override the configuration, and `--dry-run` to show the
planned run size without building or running the harnesses.

The pq-crystals entry measures the original Round 3 Kyber reference
implementation; it is not FIPS 203 ML-KEM.
