//! JSON export for raw Libcrux timing samples.

use std::fs::{self, File};
use std::path::PathBuf;

pub fn export_results(
    valid: &[f64],
    invalid: &[f64],
    algorithm: &str,
    level: u16,
    mutation: &str,
    n: usize,
    b: usize,
) {
    let results = serde_json::json!({
        "algorithm": algorithm,
        "library": "libcrux",
        "level": level,
        "mutation": mutation,
        "N": n,
        "B": b,
        "valid": valid,
        "invalid": invalid
    });

    let results_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("results");
    fs::create_dir_all(&results_directory).expect("Could not create results directory");
    let output_path = results_directory.join(format!(
        "timing_results_libcrux_{}_{}_n{}_b{}.json",
        algorithm.to_ascii_lowercase(),
        mutation,
        n,
        b
    ));
    let file = File::create(&output_path).expect("Could not create output file");

    serde_json::to_writer_pretty(file, &results).expect("Could not write JSON results");

    println!("Results saved to {}", output_path.display());
}
