//! Raw per-batch valid and invalid decapsulation timing collection.

use ml_kem::kem::Ciphertext;
use std::hint::black_box;
use std::time::Instant;

use crate::kem::HarnessKem;
use crate::mutation::{MutationMethod, alter_ciphertext};
use crate::parameter_set::ParameterSet;
use ml_kem::{MlKem512, MlKem768, MlKem1024};

const SAMPLE_CATEGORIES: [&str; 4] = [
    "valid",
    "invalid-first-bit",
    "invalid-last-bit",
    "invalid-random-bits",
];

pub(crate) struct PreparedBatch<K: HarnessKem> {
    private_key: K::DecapsulationKey,
    ciphertexts: Vec<Ciphertext<K>>,
}

pub(crate) enum PreparedSamples {
    MlKem512(Vec<PreparedBatch<MlKem512>>),
    MlKem768(Vec<PreparedBatch<MlKem768>>),
    MlKem1024(Vec<PreparedBatch<MlKem1024>>),
}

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
fn run_for<K: HarnessKem>(sample: &str, batch_size: usize) -> Result<f64, String> {
    let prepared = prepare_for::<K>(sample, batch_size)?;
    measure_batch::<K>(&prepared.private_key, &prepared.ciphertexts)
}

fn prepare_for<K: HarnessKem>(sample: &str, batch_size: usize) -> Result<PreparedBatch<K>, String> {
    let (mutation, is_valid) = match sample {
        "valid" => (MutationMethod::FirstBit, true),
        "invalid-first-bit" => (MutationMethod::FirstBit, false),
        "invalid-last-bit" => (MutationMethod::LastBit, false),
        "invalid-random-bits" => (MutationMethod::RandomBits, false),
        _ => return Err(format!("Unsupported sample category: {sample}")),
    };

    warmup::<K>(mutation)?;
    let (private_key, public_key) = K::new_keypair();
    let mut ciphertexts = Vec::with_capacity(batch_size);
    for _ in 0..batch_size {
        let (ciphertext, shared_secret) = K::encapsulate(&public_key);
        ciphertexts.push(if is_valid {
            ciphertext
        } else {
            alter_ciphertext(&ciphertext, mutation)?
        });
        black_box(shared_secret);
    }
    Ok(PreparedBatch {
        private_key,
        ciphertexts,
    })
}

fn prepare_all_for<K: HarnessKem>(batch_size: usize) -> Result<Vec<PreparedBatch<K>>, String> {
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

fn measure_prepared<K: HarnessKem>(
    samples: &[PreparedBatch<K>],
    index: usize,
) -> Result<f64, String> {
    let prepared = samples
        .get(index)
        .ok_or_else(|| "Prepared sample category is unavailable".to_owned())?;
    measure_batch::<K>(&prepared.private_key, &prepared.ciphertexts)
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
    match samples {
        PreparedSamples::MlKem512(batches) => measure_prepared::<MlKem512>(batches, index),
        PreparedSamples::MlKem768(batches) => measure_prepared::<MlKem768>(batches, index),
        PreparedSamples::MlKem1024(batches) => measure_prepared::<MlKem1024>(batches, index),
    }
}

pub(crate) fn run_one_sample(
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
