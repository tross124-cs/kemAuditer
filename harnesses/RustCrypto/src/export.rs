//! JSON export for raw RustCrypto timing samples.

use std::fs::{self, File};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

// Convert Unix time to UTC without adding a date-time dependency.
fn utc_datetime() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock is before the Unix epoch");
    let unix_seconds =
        i64::try_from(elapsed.as_secs()).expect("System clock is outside the supported date range");
    let days = unix_seconds.div_euclid(86_400);
    let seconds_of_day = unix_seconds.rem_euclid(86_400);
    let days_from_civil = days + 719_468;
    let era = days_from_civil / 146_097;
    let day_of_era = days_from_civil - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    let hour = seconds_of_day / 3_600;
    let minute = seconds_of_day % 3_600 / 60;
    let second = seconds_of_day % 60;

    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        elapsed.subsec_millis()
    )
}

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
    let datetime = utc_datetime();
    let delay_ms = match std::env::var("KEMAUDITER_DELAY") {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|error| format!("invalid KEMAUDITER_DELAY milliseconds value: {error}"))?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(error) => return Err(format!("invalid KEMAUDITER_DELAY value: {error}")),
    };
    if delay_ms > 2_147_483_647 {
        return Err("KEMAUDITER_DELAY must not exceed 2147483647 milliseconds".to_owned());
    }
    let results = serde_json::json!({
        "datetime": datetime,
        "algorithm": algorithm,
        "library": "RustCrypto",
        "level": level,
        "mutation": mutation,
        "N": n,
        "B": b,
        "verify_correctness": std::env::var("KEMAUDITER_VERIFY_CORRECTNESS")
            .map(|value| value != "0")
            .unwrap_or(true),
        "delay": delay_ms,
        "delay_unit": "ms",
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
