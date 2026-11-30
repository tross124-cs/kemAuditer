# itzmeanjan/ml-kem C++ harness

This harness builds the `itzmeanjan/ml-kem` source checkout at
`../../ml-kem-C++/ml-kem`. It uses that library's deterministic seed-based API
and fills the key-generation seeds, encapsulation seeds, randomized ciphertext
mutations, and sample-order choice with Windows `BCryptGenRandom`; it does not
use `randomshake` to generate runtime randomness.

Run it from this directory in a PowerShell with CMake and MinGW-w64 GCC available:

```powershell
python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100
```

`main.py` configures and builds the C++20 harness with CMake, verifies
valid-secret recovery and implicit rejection, then collects timings.
Unspecified values come from the repository-root `config.json`; CLI values
override the shared defaults. CMake 3.28+ and a MinGW-w64 C++20 compiler are
required. The MinGW compiler is needed because an upstream dependency uses
GNU-style inline assembly; the executable links to Windows' BCrypt library.

The upstream library's CMake target still includes `randomshake` as a
transitive header dependency, but the harness never calls its PRNG. All runtime
random bytes used by this harness come from `BCryptGenRandom`. The harness
records standardized raw timing JSON under `results/`, including a UTC ISO
8601 `datetime` timestamp.
