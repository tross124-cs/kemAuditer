mod correctness;
mod experiment;
mod export;
mod kem;
mod parameter_set;

use parameter_set::ParameterSet;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut parameter_set = ParameterSet::MlKem768;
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
            "--correctness" => run_correctness = true,
            "--help" | "-h" => {
                println!("Usage: libcrux-test [--level 512|768|1024] [--correctness]");
                println!("Default level: 768; default mode: timing experiment.");
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("Unknown argument: {arg}");
                eprintln!("Usage: libcrux-test [--level 512|768|1024] [--correctness]");
                return ExitCode::from(2);
            }
        }
    }

    if run_correctness {
        if correctness::run(parameter_set) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    } else {
        experiment::run(parameter_set);
        ExitCode::SUCCESS
    }
}
