//! Raw per-batch valid and invalid decapsulation timing collection.

use ml_kem::kem::Ciphertext;
use std::hint::black_box;
use std::time::Instant;

use crate::export::export_results;
use crate::kem::HarnessKem;
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;
use ml_kem::{MlKem512, MlKem768, MlKem1024};

// Exercise valid and invalid decapsulation before collecting measurements.
fn warmup<K: HarnessKem>(mutation: MutationMethod) -> Result<(), String> {
    let (private_key, public_key) = K::new_keypair();
    let (ciphertext, shared_secret) = K::encapsulate(&public_key);
    let invalid_ciphertext = alter_ciphertext(&ciphertext, mutation)?;
    let accepted_secret = K::decapsulate(&private_key, &ciphertext);
    let rejected_secret = K::decapsulate(&private_key, &invalid_ciphertext);
    black_box((shared_secret, accepted_secret, rejected_secret));
    Ok(())
}

// Time one ciphertext batch and return nanoseconds per decapsulation.
fn measure_batch<K: HarnessKem>(
    private_key: &K::DecapsulationKey,
    ciphertexts: &[Ciphertext<K>],
) -> Result<f64, String> {
    if ciphertexts.is_empty() {
        return Err("cannot measure an empty ciphertext batch".to_owned());
    }

    let start = Instant::now();
    for ciphertext in ciphertexts {
        black_box(K::decapsulate(private_key, ciphertext));
    }
    Ok(start.elapsed().as_nanos() as f64 / ciphertexts.len() as f64)
}

// Run N randomized valid/invalid timing pairs and export raw samples.
fn run_for<K: HarnessKem>(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<(), String> {
    let mut valid_results = Vec::with_capacity(batches);
    let mut invalid_results = Vec::with_capacity(batches);
    let debug = std::env::var("KEMAUDITER_DEBUG")
        .map(|value| value == "1")
        .unwrap_or(false);

    warmup::<K>(mutation)?;

    for batch in 0..batches {
        if debug {
            println!("Timing batch {}/{}", batch + 1, batches);
        }

        let (valid_private_key, valid_public_key) = K::new_keypair();
        let (invalid_private_key, invalid_public_key) = K::new_keypair();
        let mut valid = Vec::with_capacity(batch_size);
        let mut invalid = Vec::with_capacity(batch_size);

        for _ in 0..batch_size {
            let (valid_ciphertext, valid_secret) = K::encapsulate(&valid_public_key);
            let (invalid_ciphertext, invalid_secret) =
                K::encapsulate(&invalid_public_key);
            invalid.push(alter_ciphertext(&invalid_ciphertext, mutation)?);
            valid.push(valid_ciphertext);
            black_box((valid_secret, invalid_secret));
        }

        let mut order = [0u8; 1];
        getrandom::fill(&mut order)
            .map_err(|error| format!("Failed to randomize sample order: {error}"))?;

        if order[0] & 1 == 0 {
            valid_results.push(measure_batch::<K>(&valid_private_key, &valid)?);
            invalid_results.push(measure_batch::<K>(&invalid_private_key, &invalid)?);
        } else {
            invalid_results.push(measure_batch::<K>(&invalid_private_key, &invalid)?);
            valid_results.push(measure_batch::<K>(&valid_private_key, &valid)?);
        }
    }

    export_results(
        &valid_results,
        &invalid_results,
        parameter_set.algorithm_name(),
        parameter_set.level(),
        mutation.as_str(),
        batches,
        batch_size,
    )?;

    println!(
        "Timing experiment completed: {} valid and {} invalid measurements.",
        valid_results.len(),
        invalid_results.len()
    );
    Ok(())
}

// Dispatch timing measurements to the selected RustCrypto parameter set.
pub(crate) fn run(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<(), String> {
    if batches == 0 || batch_size == 0 {
        return Err("batches and batch-size must be positive".to_owned());
    }

    match parameter_set {
        ParameterSet::MlKem512 => run_for::<MlKem512>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem768 => run_for::<MlKem768>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem1024 => {
            run_for::<MlKem1024>(parameter_set, mutation, batches, batch_size)
        }
    }
}
