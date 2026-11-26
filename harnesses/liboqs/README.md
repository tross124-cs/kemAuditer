# liboqs harness

Python scripts in this directory:

- `experiment.py` collects raw per-batch decapsulation timings and writes JSON.
- `correctness.py` checks valid decapsulation and implicit rejection.
- `main.py` runs correctness first and starts the timing experiment only if it passes.
- `check_liboqs.py` reports the liboqs version and availability of all three ML-KEM sets.
- `parameters.py`, `mutation.py`, and `results.py` provide shared CLI, mutation, and output helpers.

Run commands from this directory in an environment with the liboqs Python binding installed:

```powershell
python check_liboqs.py
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` runs `correctness.py` before `experiment.py`; a correctness failure
stops the pipeline. Unspecified values come from the repository-root
`config.json`; runtime flags override `KEMAUDITER_*` environment settings and
config defaults. `--level`, `--mutation`, `--batches`, and `--batch-size`
select the parameter set, mutation strategy, N, and B. liboqs is Python-based,
so its settings are runtime-only. Bit positions are counted MSB-first across
the ciphertext bytes: first-bit flips the first byte's high bit and last-bit
flips the final byte's low bit. `random-bits` XORs a non-empty random bit mask.
The selected method is passed to both checks and recorded in the results
filename. Results are written to `results/` with the same metadata fields and
raw `valid` and `invalid` sample arrays as the other harnesses; no statistical
summaries or tests are run. `--output`, when used, accepts a filename saved
inside that folder.
