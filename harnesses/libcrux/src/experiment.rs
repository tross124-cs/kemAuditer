
use libcrux_ml_kem::*;
use rand::{rngs::SysRng, TryRng};
use std::hint::black_box;
use std::time::Instant;

use crate::export::export_results;

const N: usize = 100;
const B: usize = 100;

// Generate random bytes for Libcrux.
fn random_array<const L: usize>() -> [u8; L] {
    let mut rng = SysRng;
    let mut seed = [0u8; L];
    rng.try_fill_bytes(&mut seed).unwrap();
    seed
}

// Modify one bit of the ciphertext.
fn alter_ciphertext(
    ciphertext: &mlkem768::MlKem768Ciphertext,
) -> mlkem768::MlKem768Ciphertext {
    let mut modified = ciphertext.clone();
    modified[0] ^= 0x01;
    modified
}

// Warmup both valid and invalid decapsulation.
fn warmup() {
    let key_pair = mlkem768::generate_key_pair(random_array());

    let (ciphertext, _) = mlkem768::encapsulate(
        key_pair.public_key(),
        random_array(),
    );

    let invalid = alter_ciphertext(&ciphertext);

    black_box(mlkem768::decapsulate(
        key_pair.private_key(),
        &ciphertext,
    ));

    black_box(mlkem768::decapsulate(
        key_pair.private_key(),
        &invalid,
    ));
}

pub fn run() {
    let mut valid_results: Vec<f64> = Vec::with_capacity(N);
    let mut invalid_results: Vec<f64> = Vec::with_capacity(N);

    // Warmup before collecting measurements.
    warmup();

    for _n in 0..N {
        // Generate key pair.
        let key_pair = mlkem768::generate_key_pair(random_array());

        let mut valid = Vec::with_capacity(B);
        let mut invalid = Vec::with_capacity(B);

        // Generate valid and invalid ciphertexts.
        for _i in 0..B {
            let (ciphertext, _) = mlkem768::encapsulate(
                key_pair.public_key(),
                random_array(),
            );

            valid.push(ciphertext.clone());
            invalid.push(alter_ciphertext(&ciphertext));
        }

        // Randomize the order of the two sample groups.
        let mut samples = vec![
            (true, valid),
            (false, invalid),
        ];

        if random_array::<1>()[0] & 1 == 1 {
            samples.swap(0, 1);
        }

        // Measure each sample group.
        for (is_valid, sample) in samples {
            let start = Instant::now();

            for ciphertext in &sample {
                let secret = mlkem768::decapsulate(
                    key_pair.private_key(),
                    ciphertext,
                );

                black_box(secret);
            }

            let elapsed = start.elapsed();

            // Average time per decapsulation, in nanoseconds.
            let average_ns =
                elapsed.as_nanos() as f64 / B as f64;

            if is_valid {
                valid_results.push(average_ns);
            } else {
                invalid_results.push(average_ns);
            }
        }
    }

    // Export results.
    export_results(
        &valid_results,
        &invalid_results,
        N,
        B,
    );

    println!("Timing experiment completed!");
    println!("Valid measurements: {}", valid_results.len());
    println!("Invalid measurements: {}", invalid_results.len());
}
