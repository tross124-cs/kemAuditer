# kemAuditer

## Shared harness configuration

[`config.json`](./config.json) stores the default ML-KEM level, batch count
(`batches` / N), ciphertexts per batch (`batch_size` / B), debug setting,
correctness-verification setting, `delay` in milliseconds for non-C harnesses,
and `c_delay_us` in microseconds for C harnesses that use `harnesses/delay.h`.
Both delays apply immediately before each invalid decapsulation and are included
in its measured time; valid decapsulations are never delayed. Set
`disable_go_harnesses` to `true` to skip
the `kyber-k2so`, `stdlib`, and `circl` harnesses when running
`run_all_harnesses.py`; it defaults to `false`. Runtime CLI flags override
environment variables, which override the JSON defaults. Go stdlib supports
only levels 768 and 1024 because `crypto/mlkem` does not expose ML-KEM-512.

Each run creates one JSON file per supported harness and level. Each file
contains four independent arrays: `valid`, `invalid-first-bit`,
`invalid-last-bit`, and `invalid-random-bits`; every array receives N batches.
The metadata includes the algorithm, library, level, N, B, UTC timestamp,
`verify_correctness`, `delay`, and `delay_unit` values. C harness results record
`c_delay_us` as `delay` with `delay_unit` set to `us`; other harnesses record
`delay` in `ms`. Newly created result files record the configured delay;
existing results are not updated. No
`mutation` field is used.

Every batch generates its own keypair and ciphertext set for only its selected
sample category. Key generation, encapsulation, and mutation occur outside the
timed region; only decapsulation is timed. The arrays are independent samples
and are not paired by index.

## Statistical analyses

Run two-sided KS and Welch independent-sample t-tests for every current result
file with `python run_all_analyses.py`. To analyze an archive folder instead,
pass its path, for example
`python run_all_analyses.py archive/20261202T155320912994Z`. The script writes
an `analysis` mapping into each result JSON with per-distribution counts,
means, mean differences from `valid`, sample standard deviations, minimums,
maximums, and ranges (`maximum - minimum`), plus test statistics and p-values
for each available valid-vs-invalid comparison. Historical files with a
single `invalid` array and newer files with separate mutation arrays are
supported. Passing the archive root processes results in every archive
subfolder, including incomplete runs.

Run the Welch analysis on one file with
`python analysis/independent_t_test.py <results-file>`.

Apply Holm-Bonferroni correction to all KS tests in the archive with
`python analysis/holm_correction.py`. To select one or more archive folders,
pass them as positional arguments; all tests across the selected folders are
pass them as positional arguments; all KS tests across the selected folders
are corrected together as one family. Adjusted values are added only to KS
tests as `holm_adjusted_p_value`; Welch t-test p-values are not adjusted. Each
analysis records the correction method, test type, and family size. If a result
file does not yet contain an `analysis` mapping, the script calculates it from
that file's timing samples before applying the correction. The script also
prints the count of significant adjusted p-values using α = 0.05.

Plot sorted raw KS p-values against their increasing Holm thresholds with
`python analysis/holm_plot.py`. Pass one or more archive folders to plot a
specific family, and use `--output <image-file>` to save the graph instead of
opening a window.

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
