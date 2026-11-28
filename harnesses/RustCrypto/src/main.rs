// RustCrypto harness entry point.
// Run `python main.py --level 512 --mutation first-bit --batches 100 --batch-size 100`
// from this directory to verify correctness before collecting timings.
mod correctness;
mod experiment;
mod export;
mod kem;
mod mutation;
mod parameter_set;

use mutation::MutationMethod;
use parameter_set::ParameterSet;
use std::process::ExitCode;

// Print the supported command-line options and compile-time defaults.
fn print_usage() {
    println!(
        "Usage: RustCrypto [--level 512|768|1024] \
         [--mutation first-bit|last-bit|random-bits] \
         [--batches N] [--batch-size B] [--correctness]"
    );
    println!(
        "Defaults: level {}, mutation {}, batches {}, batch-size {}.",
        env!("KEMAUDITER_DEFAULT_LEVEL"),
        env!("KEMAUDITER_DEFAULT_MUTATION"),
        env!("KEMAUDITER_DEFAULT_BATCHES"),
        env!("KEMAUDITER_DEFAULT_BATCH_SIZE")
    );
}

// Parse options, then run either correctness checks or the timing experiment.
fn main() -> ExitCode {
    let mut parameter_set = ParameterSet::parse(env!("KEMAUDITER_DEFAULT_LEVEL"))
        .expect("build configuration contains an invalid level");
    let mut mutation = MutationMethod::parse(env!("KEMAUDITER_DEFAULT_MUTATION"))
        .expect("build configuration contains an invalid mutation");
    let mut batches = env!("KEMAUDITER_DEFAULT_BATCHES")
        .parse::<usize>()
        .expect("build configuration contains invalid batches");
    let mut batch_size = env!("KEMAUDITER_DEFAULT_BATCH_SIZE")
        .parse::<usize>()
        .expect("build configuration contains invalid batch_size");
    let mut run_correctness = false;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--level" => {
                let Some(level) = args.next() else {
                    eprintln!("--level requires 512, 768, or 1024.");
                    return ExitCode::from(2);
                };
                let Some(parsed_level) = ParameterSet::parse(&level) else {
                    eprintln!("Unsupported ML-KEM level: {level}. Choose 512, 768, or 1024.");
                    return ExitCode::from(2);
                };
                parameter_set = parsed_level;
            }
            "--mutation" => {
                let Some(value) = args.next() else {
                    eprintln!("--mutation requires first-bit, last-bit, or random-bits.");
                    return ExitCode::from(2);
                };
                let Some(parsed_mutation) = MutationMethod::parse(&value) else {
                    eprintln!(
                        "Unsupported mutation method: {value}. Choose first-bit, last-bit, or random-bits."
                    );
                    return ExitCode::from(2);
                };
                mutation = parsed_mutation;
            }
            "--batches" => {
                let Some(value) = args.next() else {
                    eprintln!("--batches requires a positive integer.");
                    return ExitCode::from(2);
                };
                let Ok(parsed_batches) = value.parse::<usize>() else {
                    eprintln!("--batches requires a positive integer.");
                    return ExitCode::from(2);
                };
                if parsed_batches == 0 {
                    eprintln!("--batches must be greater than zero.");
                    return ExitCode::from(2);
                }
                batches = parsed_batches;
            }
            "--batch-size" => {
                let Some(value) = args.next() else {
                    eprintln!("--batch-size requires a positive integer.");
                    return ExitCode::from(2);
                };
                let Ok(parsed_batch_size) = value.parse::<usize>() else {
                    eprintln!("--batch-size requires a positive integer.");
                    return ExitCode::from(2);
                };
                if parsed_batch_size == 0 {
                    eprintln!("--batch-size must be greater than zero.");
                    return ExitCode::from(2);
                }
                batch_size = parsed_batch_size;
            }
            "--correctness" => run_correctness = true,
            "--help" | "-h" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("Unknown argument: {arg}");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    if run_correctness {
        match correctness::run(parameter_set, mutation, batches, batch_size) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("Correctness verification failed: {error}");
                ExitCode::FAILURE
            }
        }
    } else {
        match experiment::run(parameter_set, mutation, batches, batch_size) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Timing experiment failed: {error}");
                ExitCode::FAILURE
            }
        }
    }
}
