use std::fs::File;

pub fn export_results(
    valid: &[f64],
    invalid: &[f64],
    algorithm: &str,
    mutation: &str,
    n: usize,
    b: usize,
) {
    let results = serde_json::json!({
        "algorithm": algorithm,
        "mutation": mutation,
        "N": n,
        "B": b,
        "valid": valid,
        "invalid": invalid
    });

    let output_path = format!(
        "timing_results_{}_{}_n{}_b{}.json",
        algorithm.to_ascii_lowercase(),
        mutation,
        n,
        b
    );
    let file = File::create(&output_path).expect("Could not create output file");

    serde_json::to_writer_pretty(file, &results).expect("Could not write JSON results");

    println!("Results saved to {output_path}");
}
