//! JSON export for raw RustCrypto timing samples.

use std::fs::{self, File};
use std::path::PathBuf;

// Write shared metadata and raw valid/invalid nanosecond samples to JSON.
pub(crate) fn export_results(
    valid: &[f64],
    invalid: &[f64],
    algorithm: &str,
    level: u16,
    mutation: &str,
    n: usize,
    b: usize,
) -> Result<(), String> {
    let results = serde_json::json!({
        "algorithm": algorithm,
        "library": "RustCrypto",
        "level": level,
        "mutation": mutation,
        "N": n,
        "B": b,
        "valid": valid,
        "invalid": invalid
    });

    let results_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("results");
    fs::create_dir_all(&results_directory)
        .map_err(|error| format!("Could not create results directory: {error}"))?;
    let output_path = results_directory.join(format!(
        "timing_results_rustcrypto_{}_{}_n{}_b{}.json",
        algorithm.to_ascii_lowercase(),
        mutation,
        n,
        b
    ));
    let file = File::create(&output_path)
        .map_err(|error| format!("Could not create {}: {error}", output_path.display()))?;
    serde_json::to_writer_pretty(file, &results)
        .map_err(|error| format!("Could not write {}: {error}", output_path.display()))?;

    println!("Results saved to {}", output_path.display());
    Ok(())
}
