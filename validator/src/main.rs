//! Usage: cz-validate [--abi v1|v2] <module.wasm> <memory_page_limit>

use std::process::ExitCode;

use cz_validator::{AbiVersion, check_for_abi};

fn parse_abi(raw: &str) -> Option<AbiVersion> {
    match raw {
        "v1" | "1" => Some(AbiVersion::V1),
        "v2" | "2" => Some(AbiVersion::V2),
        _ => None,
    }
}

fn parse_args(args: &[String]) -> Option<(AbiVersion, String, u64)> {
    let mut abi = AbiVersion::V1;
    let mut positionals: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--abi" {
            let val = args.get(idx + 1)?;
            abi = parse_abi(val)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--abi=") {
            abi = parse_abi(val)?;
            idx += 1;
        } else if arg.starts_with("--") {
            return None;
        } else {
            positionals.push(arg.to_string());
            idx += 1;
        }
    }
    if positionals.len() != 2 {
        return None;
    }
    let limit = positionals[1].parse::<u64>().ok()?;
    Some((abi, positionals[0].clone(), limit))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some((abi, path, limit)) = parse_args(&args[1..]) else {
        eprintln!("usage: cz-validate [--abi v1|v2] <module.wasm> <memory_page_limit>");
        return ExitCode::from(2);
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{path}: {error}");
            return ExitCode::from(2);
        }
    };
    match check_for_abi(&bytes, limit, abi) {
        Ok(()) => {
            let label = match abi {
                AbiVersion::V1 => "Construct ABI v1",
                AbiVersion::V2 => "Reflex ABI v2",
            };
            println!("{path}: passes {label} ({} bytes)", bytes.len());
            ExitCode::SUCCESS
        }
        Err(issues) => {
            for issue in issues {
                eprintln!("{path}: {issue}");
            }
            ExitCode::FAILURE
        }
    }
}
