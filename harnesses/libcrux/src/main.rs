// Libcrux harness entry point.
// Build/run via the Python orchestrator:
//   python main.py --level 512 --mutation random-bits --batches 100 --batch-size 100
// Direct Rust run: cargo run --release --locked -- --level 512 --mutation random-bits
//   --batches 100 --batch-size 100
mod correctness;
mod experiment;
mod kem;
mod mutation;
mod parameter_set;

use mutation::MutationMethod;
use parameter_set::ParameterSet;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    // Defaults come from build.rs; CLI flags for level, mutation, N, and B
    // override them for this run.
    // CLI values override compile-time defaults embedded by build.rs.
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
    let mut worker_mode = false;
    let mut sample = None;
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
            "--worker" => worker_mode = true,
            "--sample" => {
                let Some(value) = args.next() else {
                    eprintln!("--sample requires a sample category.");
                    return ExitCode::from(2);
                };
                sample = Some(value);
            }
            "--help" | "-h" => {
                println!(
                    "Usage: libcrux-test [--level 512|768|1024] [--mutation first-bit|last-bit|random-bits] [--batches N] [--batch-size B] [--correctness]"
                );
                println!(
                    "Defaults: level {}, mutation {}, batches {}, batch-size {}.",
                    env!("KEMAUDITER_DEFAULT_LEVEL"),
                    env!("KEMAUDITER_DEFAULT_MUTATION"),
                    env!("KEMAUDITER_DEFAULT_BATCHES"),
                    env!("KEMAUDITER_DEFAULT_BATCH_SIZE")
                );
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("Unknown argument: {arg}");
                eprintln!(
                    "Usage: libcrux-test [--level 512|768|1024] [--mutation first-bit|last-bit|random-bits] [--batches N] [--batch-size B] [--correctness]"
                );
                return ExitCode::from(2);
            }
        }
    }

    if run_correctness && (worker_mode || sample.is_some()) {
        eprintln!("--correctness cannot be combined with sample mode.");
        return ExitCode::from(2);
    }
    if worker_mode && sample.is_some() {
        eprintln!("--worker cannot be combined with --sample.");
        return ExitCode::from(2);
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
    } else if worker_mode {
        let mut prepared = match experiment::prepare_samples(parameter_set, batch_size) {
            Ok(prepared) => prepared,
            Err(error) => {
                eprintln!("Could not prepare worker samples: {error}");
                return ExitCode::FAILURE;
            }
        };
        println!("KEMAUDITER_WORKER_READY=1");
        if let Err(error) = io::stdout().flush() {
            eprintln!("Could not flush worker-ready signal: {error}");
            return ExitCode::FAILURE;
        }
        for line in io::stdin().lock().lines() {
            let sample = match line {
                Ok(sample) => sample,
                Err(error) => {
                    eprintln!("Could not read sample request: {error}");
                    return ExitCode::FAILURE;
                }
            };
            let timing = match experiment::measure_prepared_sample(&prepared, &sample) {
                Ok(timing) => timing,
                Err(error) => {
                    eprintln!("Timing sample failed: {error}");
                    return ExitCode::FAILURE;
                }
            };
            prepared = match experiment::prepare_samples(parameter_set, batch_size) {
                Ok(prepared) => prepared,
                Err(error) => {
                    eprintln!("Could not prepare next worker samples: {error}");
                    return ExitCode::FAILURE;
                }
            };
            println!("KEMAUDITER_SAMPLE_RESULT={timing:.9}");
            if let Err(error) = io::stdout().flush() {
                eprintln!("Could not flush sample result: {error}");
                return ExitCode::FAILURE;
            }
        }
        ExitCode::SUCCESS
    } else if let Some(sample) = sample {
        match experiment::run_one_sample(parameter_set, &sample, batch_size) {
            Ok(timing) => {
                println!("KEMAUDITER_SAMPLE_RESULT={timing:.9}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Timing sample failed: {error}");
                ExitCode::FAILURE
            }
        }
    } else {
        eprintln!("Provide --sample or --worker.");
        ExitCode::from(2)
    }
}
