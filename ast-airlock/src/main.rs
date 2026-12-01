//! CLI entrypoint for `cz-ast-airlock`.
//!
//! Usage:
//!   cz-ast-airlock --check-workspace <constructs_dir>
//!   cz-ast-airlock --list-members <constructs_dir>
//!   cz-ast-airlock --check <submitted_dir> [--slug <slug>]
//!   cz-ast-airlock --check-source <lib.rs>

use std::path::PathBuf;
use std::process::ExitCode;

use cz_ast_airlock::{check_source, check_submitted_dir, check_workspace};

fn print_usage() {
    eprintln!(
        "usage:\n  cz-ast-airlock --check-workspace <constructs_dir>\n  cz-ast-airlock --list-members <constructs_dir>\n  cz-ast-airlock --check <submitted_dir> [--slug <slug>]\n  cz-ast-airlock --check-source <lib.rs>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(mode) = args.get(1).map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    match mode {
        "--check-workspace" | "--list-members" => {
            let Some(dir) = args.get(2) else {
                print_usage();
                return ExitCode::from(2);
            };
            match check_workspace(&PathBuf::from(dir)) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("WorkspaceReport serializes")
                    );
                    ExitCode::SUCCESS
                }
                Err(fault) => {
                    eprintln!(
                        "{}",
                        serde_json::to_string(&fault).expect("AirlockFault serializes")
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "--check" => {
            let Some(dir) = args.get(2) else {
                print_usage();
                return ExitCode::from(2);
            };
            let slug = if args.get(3).map(String::as_str) == Some("--slug") {
                args.get(4).map(String::as_str)
            } else {
                None
            };
            match check_submitted_dir(&PathBuf::from(dir), slug) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string(&report).expect("ConstructReport serializes")
                    );
                    ExitCode::SUCCESS
                }
                Err(fault) => {
                    eprintln!(
                        "{}",
                        serde_json::to_string(&fault).expect("AirlockFault serializes")
                    );
                    ExitCode::FAILURE
                }
            }
        }
        "--check-source" => {
            let Some(path) = args.get(2) else {
                print_usage();
                return ExitCode::from(2);
            };
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("{path}: {err}");
                    return ExitCode::from(2);
                }
            };
            match check_source(&bytes) {
                Ok(ast_nodes) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "source_bytes": bytes.len(),
                            "ast_nodes": ast_nodes
                        })
                    );
                    ExitCode::SUCCESS
                }
                Err(fault) => {
                    eprintln!(
                        "{}",
                        serde_json::to_string(&fault).expect("AirlockFault serializes")
                    );
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
