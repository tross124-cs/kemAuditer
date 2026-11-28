use serde_json::Value;
use std::env;
use std::fs;
use std::path::PathBuf;

// Resolve a configuration field using its environment override if present.
fn configured_value(config: &Value, key: &str, environment_variable: &str) -> String {
    env::var(environment_variable).unwrap_or_else(|_| match &config[key] {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => String::new(),
    })
}

// Stop the build when a workload count is not a positive integer.
fn positive_integer(value: &str, name: &str) {
    match value.parse::<usize>() {
        Ok(parsed) if parsed > 0 => {}
        _ => panic!("{name} must be a positive integer"),
    }
}

// Load repository defaults and embed validated settings into the Rust binary.
fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let config_path = manifest_dir.join("..").join("..").join("config.json");
    println!("cargo:rerun-if-changed={}", config_path.display());
    for name in [
        "KEMAUDITER_LEVEL",
        "KEMAUDITER_MUTATION",
        "KEMAUDITER_BATCHES",
        "KEMAUDITER_BATCH_SIZE",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }

    let contents = fs::read_to_string(&config_path)
        .unwrap_or_else(|error| panic!("Cannot read {}: {error}", config_path.display()));
    let config: Value = serde_json::from_str(&contents)
        .unwrap_or_else(|error| panic!("Invalid JSON in {}: {error}", config_path.display()));

    let level = configured_value(&config, "level", "KEMAUDITER_LEVEL");
    if !matches!(level.as_str(), "512" | "768" | "1024") {
        panic!("level must be 512, 768, or 1024");
    }

    let mutation = configured_value(&config, "mutation", "KEMAUDITER_MUTATION");
    if !matches!(mutation.as_str(), "first-bit" | "last-bit" | "random-bits") {
        panic!("mutation must be first-bit, last-bit, or random-bits");
    }

    let batches = configured_value(&config, "batches", "KEMAUDITER_BATCHES");
    positive_integer(&batches, "batches");

    let batch_size = configured_value(&config, "batch_size", "KEMAUDITER_BATCH_SIZE");
    positive_integer(&batch_size, "batch_size");

    println!("cargo:rustc-env=KEMAUDITER_DEFAULT_LEVEL={level}");
    println!("cargo:rustc-env=KEMAUDITER_DEFAULT_MUTATION={mutation}");
    println!("cargo:rustc-env=KEMAUDITER_DEFAULT_BATCHES={batches}");
    println!("cargo:rustc-env=KEMAUDITER_DEFAULT_BATCH_SIZE={batch_size}");
}
