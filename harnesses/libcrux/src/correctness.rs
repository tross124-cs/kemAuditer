//! Correctness checks for valid decapsulation and implicit rejection.

use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE, MlKemSharedSecret, SHARED_SECRET_SIZE};
use rand::{TryRng, rngs::SysRng};

use crate::kem::{Kem, MlKem512, MlKem768, MlKem1024};
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;

fn random_array<const L: usize>() -> [u8; L] {
    let mut rng = SysRng;
    let mut seed = [0u8; L];
    rng.try_fill_bytes(&mut seed)
        .expect("System random number generator failed");
    seed
}

fn secrets_equal(left: &MlKemSharedSecret, right: &MlKemSharedSecret) -> bool {
    // Constant-work comparison prevents timing differences in the check.
    left.iter()
        .zip(right.iter())
        .fold(0u8, |difference, (left_byte, right_byte)| {
            difference | (left_byte ^ right_byte)
        })
        == 0
}

// Fail when a valid ciphertext yields the wrong secret or an invalid
// ciphertext yields the original secret.
fn run_for<K: Kem>(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<bool, String> {
    let mut accepted_secret_mismatches = 0;
    let mut rejected_secret_matches = 0;
    let debug = std::env::var("KEMAUDITER_DEBUG")
        .map(|value| value == "1")
        .unwrap_or(false);

    for batch in 0..batches {
        if debug {
            println!("Correctness batch {}/{}", batch + 1, batches);
        }

        let key_pair = K::generate_key_pair(random_array::<KEY_GENERATION_SEED_SIZE>());
        let mut samples = Vec::with_capacity(batch_size);

        for _ in 0..batch_size {
            let (valid_ciphertext, original_secret) = K::encapsulate(
                K::public_key(&key_pair),
                random_array::<SHARED_SECRET_SIZE>(),
            );
            let invalid_ciphertext = alter_ciphertext(&valid_ciphertext, mutation)?;
            samples.push((original_secret, valid_ciphertext, invalid_ciphertext));
        }

        for (original_secret, valid_ciphertext, invalid_ciphertext) in samples {
            let accepted_secret = K::decapsulate(K::private_key(&key_pair), &valid_ciphertext);
            let rejected_secret = K::decapsulate(K::private_key(&key_pair), &invalid_ciphertext);

            if !secrets_equal(&original_secret, &accepted_secret) {
                accepted_secret_mismatches += 1;
            }
            if secrets_equal(&original_secret, &rejected_secret) {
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

pub fn run(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<bool, String> {
    match parameter_set {
        ParameterSet::MlKem512 => run_for::<MlKem512>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem768 => run_for::<MlKem768>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem1024 => {
            run_for::<MlKem1024>(parameter_set, mutation, batches, batch_size)
        }
    }
}
