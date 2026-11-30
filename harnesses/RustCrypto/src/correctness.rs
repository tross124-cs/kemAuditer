//! Correctness checks for valid decapsulation and implicit rejection.

use crate::kem::HarnessKem;
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;
use ml_kem::{MlKem512, MlKem768, MlKem1024};

// Verify valid-secret recovery and implicit rejection across N batches.
fn run_for<K: HarnessKem>(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<bool, String> {
    let mut accepted_secret_mismatches = 0usize;
    let mut rejected_secret_matches = 0usize;
    let debug = std::env::var("KEMAUDITER_DEBUG")
        .map(|value| value == "1")
        .unwrap_or(false);

    for batch in 0..batches {
        if debug {
            println!("Correctness batch {}/{}", batch + 1, batches);
        }

        let (private_key, public_key) = K::new_keypair();
        let mut samples = Vec::with_capacity(batch_size);

        for _ in 0..batch_size {
            let (valid_ciphertext, original_secret) = K::encapsulate(&public_key);
            let invalid_ciphertext = alter_ciphertext(&valid_ciphertext, mutation)?;
            samples.push((original_secret, valid_ciphertext, invalid_ciphertext));
        }

        for (original_secret, valid_ciphertext, invalid_ciphertext) in samples {
            let accepted_secret = K::decapsulate(&private_key, &valid_ciphertext);
            let rejected_secret = K::decapsulate(&private_key, &invalid_ciphertext);

            if original_secret != accepted_secret {
                accepted_secret_mismatches += 1;
            }
            if original_secret == rejected_secret {
                rejected_secret_matches += 1;
            }
        }
    }

    if accepted_secret_mismatches != 0 || rejected_secret_matches != 0 {
        eprintln!(
            "{} correctness verification failed: {} valid-secret mismatches, \
             {} invalid-secret matches.",
            parameter_set.algorithm_name(),
            accepted_secret_mismatches,
            rejected_secret_matches
        );
        return Ok(false);
    }

    println!(
        "{} correctness verified across {} batches of {} ciphertexts.",
        parameter_set.algorithm_name(),
        batches,
        batch_size
    );
    Ok(true)
}

// Dispatch correctness checks to the selected RustCrypto parameter set.
pub(crate) fn run(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<bool, String> {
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
