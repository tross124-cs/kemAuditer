//! Raw decapsulation timing collection.

use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE};
use rand::{TryRng, rngs::SysRng};
use std::hint::black_box;
use std::time::{Duration, Instant};

use crate::kem::{Kem, MlKem512, MlKem768, MlKem1024};
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;

const SAMPLE_CATEGORIES: [&str; 4] = [
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
];

pub(crate) struct PreparedBatch<K: Kem> {
    key_pair: K::KeyPair,
    ciphertexts: Vec<K::Ciphertext>,
}

pub(crate) enum PreparedSamples {
    MlKem512(Vec<PreparedBatch<MlKem512>>),
    MlKem768(Vec<PreparedBatch<MlKem768>>),
    MlKem1024(Vec<PreparedBatch<MlKem1024>>),
}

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

fn measure_batch<K: Kem>(
    private_key: &K::PrivateKey,
    ciphertexts: &[K::Ciphertext],
    invalid: bool,
) -> Result<f64, String> {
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
    let start = Instant::now();
    let delay = Duration::from_millis(delay_ms);
    for ciphertext in ciphertexts {
        if invalid && !delay.is_zero() {
            let deadline = Instant::now() + delay;
            while Instant::now() < deadline {
                std::hint::spin_loop();
            }
        }
        black_box(K::decapsulate(private_key, ciphertext));
    }
    Ok(start.elapsed().as_nanos() as f64 / ciphertexts.len() as f64)
}

fn run_for<K: Kem>(sample: &str, batch_size: usize) -> Result<f64, String> {
    let prepared = prepare_for::<K>(sample, batch_size)?;
    measure_batch::<K>(
        K::private_key(&prepared.key_pair),
        &prepared.ciphertexts,
        sample != "valid",
    )
}

fn prepare_for<K: Kem>(sample: &str, batch_size: usize) -> Result<PreparedBatch<K>, String> {
    let (mutation, is_valid) = match sample {
        "valid" => (MutationMethod::FirstBit, true),
        "invalid-first-bit" => (MutationMethod::FirstBit, false),
        "invalid-last-bit" => (MutationMethod::LastBit, false),
        "invalid-random-bits" => (MutationMethod::RandomBits, false),
        _ => return Err(format!("Unsupported sample category: {sample}")),
    };
    warmup::<K>(mutation)?;
    let key_pair = K::generate_key_pair(random_array::<KEY_GENERATION_SEED_SIZE>());
    let mut ciphertexts = Vec::with_capacity(batch_size);
    for _ in 0..batch_size {
        let (ciphertext, shared_secret) = K::encapsulate(
            K::public_key(&key_pair),
            random_array::<SHARED_SECRET_SIZE>(),
        );
        ciphertexts.push(if is_valid {
            ciphertext
        } else {
            alter_ciphertext(&ciphertext, mutation)?
        });
        black_box(shared_secret);
    }
    Ok(PreparedBatch {
        key_pair,
        ciphertexts,
    })
}

fn prepare_all_for<K: Kem>(batch_size: usize) -> Result<Vec<PreparedBatch<K>>, String> {
    SAMPLE_CATEGORIES
        .iter()
        .map(|sample| prepare_for::<K>(sample, batch_size))
        .collect()
}

fn sample_index(sample: &str) -> Result<usize, String> {
    SAMPLE_CATEGORIES
        .iter()
        .position(|category| *category == sample)
        .ok_or_else(|| format!("Unsupported sample category: {sample}"))
}

fn measure_prepared<K: Kem>(
    samples: &[PreparedBatch<K>],
    index: usize,
    invalid: bool,
) -> Result<f64, String> {
    let prepared = samples
        .get(index)
        .ok_or_else(|| "Prepared sample category is unavailable".to_owned())?;
    measure_batch::<K>(
        K::private_key(&prepared.key_pair),
        &prepared.ciphertexts,
        invalid,
    )
}

pub(crate) fn prepare_samples(
    parameter_set: ParameterSet,
    batch_size: usize,
) -> Result<PreparedSamples, String> {
    if batch_size == 0 {
        return Err("batch-size must be positive".to_owned());
    }
    match parameter_set {
        ParameterSet::MlKem512 => Ok(PreparedSamples::MlKem512(prepare_all_for::<MlKem512>(
            batch_size,
        )?)),
        ParameterSet::MlKem768 => Ok(PreparedSamples::MlKem768(prepare_all_for::<MlKem768>(
            batch_size,
        )?)),
        ParameterSet::MlKem1024 => Ok(PreparedSamples::MlKem1024(prepare_all_for::<MlKem1024>(
            batch_size,
        )?)),
    }
}

pub(crate) fn measure_prepared_sample(
    samples: &PreparedSamples,
    sample: &str,
) -> Result<f64, String> {
    let index = sample_index(sample)?;
    let invalid = sample != "valid";
    match samples {
        PreparedSamples::MlKem512(batches) => measure_prepared::<MlKem512>(batches, index, invalid),
        PreparedSamples::MlKem768(batches) => measure_prepared::<MlKem768>(batches, index, invalid),
        PreparedSamples::MlKem1024(batches) => {
            measure_prepared::<MlKem1024>(batches, index, invalid)
        }
    }
}

pub fn run_one_sample(
    parameter_set: ParameterSet,
    sample: &str,
    batch_size: usize,
) -> Result<f64, String> {
    if batch_size == 0 {
        return Err("batch-size must be positive".to_owned());
    }
    match parameter_set {
        ParameterSet::MlKem512 => run_for::<MlKem512>(sample, batch_size),
        ParameterSet::MlKem768 => run_for::<MlKem768>(sample, batch_size),
        ParameterSet::MlKem1024 => run_for::<MlKem1024>(sample, batch_size),
    }
}
