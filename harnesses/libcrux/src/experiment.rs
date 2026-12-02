//! Raw decapsulation timing collection.

use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE};
use rand::{TryRng, rngs::SysRng};
use std::hint::black_box;
use std::time::Instant;

use crate::export::export_results;
use crate::kem::{Kem, MlKem512, MlKem768, MlKem1024};
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;

// Fill a fixed-size seed from the system random number generator.
fn random_array<const L: usize>() -> [u8; L] {
    let mut rng = SysRng;
    let mut seed = [0u8; L];
    rng.try_fill_bytes(&mut seed)
        .expect("System random number generator failed");
    seed
}

// Warm up valid and invalid decapsulation paths before timed batches.
fn warmup<K: Kem>(mutation: MutationMethod) -> Result<(), String> {
    let key_pair = K::generate_key_pair(random_array::<KEY_GENERATION_SEED_SIZE>());
    let (ciphertext, _) = K::encapsulate(
        K::public_key(&key_pair),
        random_array::<SHARED_SECRET_SIZE>(),
    );
    let invalid = alter_ciphertext(&ciphertext, mutation)?;

    black_box(K::decapsulate(K::private_key(&key_pair), &ciphertext));
    black_box(K::decapsulate(K::private_key(&key_pair), &invalid));
    Ok(())
}

fn measure_batch<K: Kem>(private_key: &K::PrivateKey, ciphertexts: &[K::Ciphertext]) -> f64 {
    let start = Instant::now();
    for ciphertext in ciphertexts {
        black_box(K::decapsulate(private_key, ciphertext));
    }
    start.elapsed().as_nanos() as f64 / ciphertexts.len() as f64
}

fn run_for<K: Kem>(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<(), String> {
    // N is the batch count and B is the ciphertext count per batch.
    let mut valid_results: Vec<f64> = Vec::with_capacity(batches);
    let mut invalid_results: Vec<f64> = Vec::with_capacity(batches);
    let debug = std::env::var("KEMAUDITER_DEBUG")
        .map(|value| value == "1")
        .unwrap_or(false);

    warmup::<K>(mutation)?;

    for batch in 0..batches {
        if debug {
            println!("Timing batch {}/{}", batch + 1, batches);
        }

        let valid_key_pair =
            K::generate_key_pair(random_array::<KEY_GENERATION_SEED_SIZE>());
        let invalid_key_pair =
            K::generate_key_pair(random_array::<KEY_GENERATION_SEED_SIZE>());
        let mut valid = Vec::with_capacity(batch_size);
        let mut invalid = Vec::with_capacity(batch_size);

        for _ in 0..batch_size {
            let (valid_ciphertext, valid_secret) = K::encapsulate(
                K::public_key(&valid_key_pair),
                random_array::<SHARED_SECRET_SIZE>(),
            );
            let (invalid_ciphertext, invalid_secret) = K::encapsulate(
                K::public_key(&invalid_key_pair),
                random_array::<SHARED_SECRET_SIZE>(),
            );
            valid.push(valid_ciphertext);
            invalid.push(alter_ciphertext(&invalid_ciphertext, mutation)?);
            black_box((valid_secret, invalid_secret));
        }

        let mut samples = vec![(true, valid), (false, invalid)];
        if random_array::<1>()[0] & 1 == 1 {
            samples.swap(0, 1);
        }

        for (is_valid, sample) in samples {
            let average_ns = if is_valid {
                measure_batch::<K>(K::private_key(&valid_key_pair), &sample)
            } else {
                measure_batch::<K>(K::private_key(&invalid_key_pair), &sample)
            };
            if is_valid {
                valid_results.push(average_ns);
            } else {
                invalid_results.push(average_ns);
            }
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
    );

    println!("Timing experiment completed!");
    println!("Valid measurements: {}", valid_results.len());
    println!("Invalid measurements: {}", invalid_results.len());
    Ok(())
}

pub fn run(
    parameter_set: ParameterSet,
    mutation: MutationMethod,
    batches: usize,
    batch_size: usize,
) -> Result<(), String> {
    match parameter_set {
        ParameterSet::MlKem512 => run_for::<MlKem512>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem768 => run_for::<MlKem768>(parameter_set, mutation, batches, batch_size),
        ParameterSet::MlKem1024 => {
            run_for::<MlKem1024>(parameter_set, mutation, batches, batch_size)
        }
    }
}
