use std::fs::File;

pub fn export_results(
    valid: &[f64],
    invalid: &[f64],
    n: usize,
    b: usize,
) {
    let results = serde_json::json!({
        "algorithm": "ML-KEM-768",
        "N": n,
        "B": b,
        "valid": valid,
        "invalid": invalid
    });

    let file = File::create("timing_results.json")
        .expect("Could not create output file");

    serde_json::to_writer_pretty(file, &results)
        .expect("Could not write JSON results");

    println!("Results saved to timing_results.json");
}