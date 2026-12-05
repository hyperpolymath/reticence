// SPDX-License-Identifier: MPL-2.0
//! reticence: the estate secrets scanner.
//!
//! One binary for the three estate checks:
//!
//! ```text
//! reticence tree    [--source DIR] [--config FILE]... [--max-target-megabytes N]
//! reticence history [--source DIR] [--config FILE]... [--log-opts OPTS] [--max-target-megabytes N]
//! reticence rust    [--source DIR]
//! reticence shell   [--source DIR]
//! ```
//!
//! `tree` and `history` together are `scan / gitleaks`; `rust` is
//! `scan / rust-secrets`; `shell` is `scan / shell-secrets`. Each `--config`
//! is a separate pass; with none, the built-in rules run alone.
//!
//! Output names a place and a rule, never the secret. Exit 0 means clean,
//! 1 means findings, 2 means the scan could not run.

mod config;
mod detect;
mod rust_secrets;
mod shell_secrets;
mod sources;

use config::Config;
use sources::{Ignore, Report};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: reticence <tree|history|rust|shell> [--source DIR] [--config FILE]... \
[--log-opts OPTS] [--max-target-megabytes N]";

struct Args {
    command: String,
    source: PathBuf,
    configs: Vec<String>,
    log_opts: String,
    max_mb: usize,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let command = it.next().ok_or(USAGE)?;
    let mut a = Args {
        command,
        source: PathBuf::from("."),
        configs: Vec::new(),
        log_opts: String::new(),
        max_mb: 5,
    };
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--source" => a.source = PathBuf::from(value()?),
            "--config" => a.configs.push(value()?),
            "--log-opts" => a.log_opts = value()?,
            "--max-target-megabytes" => {
                a.max_mb = value()?
                    .parse()
                    .map_err(|_| "--max-target-megabytes needs a whole number")?
            }
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    Ok(a)
}

fn leaks(a: &Args, history: bool) -> Result<bool, String> {
    let configs = if a.configs.is_empty() {
        vec![("built-in rules".to_string(), Config::default_rules()?)]
    } else {
        a.configs
            .iter()
            .map(|p| Ok((p.clone(), Config::load(p)?)))
            .collect::<Result<_, String>>()?
    };
    if history {
        sources::require_full_history(&a.source)?;
    }
    let ignore = Ignore::load(&a.source)?;
    let mut all: Vec<Report> = Vec::new();
    for (name, cfg) in &configs {
        let found = if history {
            sources::scan_history(cfg, &a.source, &a.log_opts, a.max_mb)?
        } else {
            sources::scan_tree(cfg, &a.source, a.max_mb)?
        };
        let kept: Vec<Report> = found.into_iter().filter(|r| !ignore.hides(r)).collect();
        eprintln!(
            "{name}: {} rule(s), {} finding(s)",
            cfg.rules.len(),
            kept.len()
        );
        all.extend(kept);
    }
    all.sort();
    all.dedup();
    for r in &all {
        println!("{}", r.fingerprint());
    }
    let scope = if history {
        if a.log_opts.trim().is_empty() {
            "history (--all)".to_string()
        } else {
            format!("history ({})", a.log_opts.trim())
        }
    } else {
        "working tree".to_string()
    };
    if all.is_empty() {
        eprintln!("reticence: {scope}: no leaks found");
    } else {
        eprintln!(
            "reticence: {scope}: {} finding(s). Secret values are never printed. \
Each line above is a gitleaks fingerprint; a false positive can go in .gitleaksignore.",
            all.len()
        );
    }
    Ok(all.is_empty())
}

fn rust(a: &Args) -> Result<bool, String> {
    match rust_secrets::scan(&a.source)? {
        None => {
            eprintln!("No Cargo.toml found: skipping the Rust secrets check.");
            Ok(true)
        }
        Some(hits) if hits.is_empty() => {
            eprintln!("No hardcoded secrets detected in Rust sources.");
            Ok(true)
        }
        Some(hits) => {
            for (file, line) in &hits {
                println!("{file}:{line}: hardcoded-secret pattern match (line text withheld)");
            }
            eprintln!(
                "Potential hardcoded secrets in {} place(s). Use environment variables instead.",
                hits.len()
            );
            Ok(false)
        }
    }
}

fn shell(a: &Args) -> Result<bool, String> {
    let hits = shell_secrets::scan(&a.source)?;
    if hits.is_empty() {
        eprintln!("No hardcoded shell/source credentials detected.");
        return Ok(true);
    }
    for f in &hits {
        println!("{f}");
    }
    eprintln!("Hardcoded credential material in {} file(s).", hits.len());
    Ok(false)
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("reticence: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match args.command.as_str() {
        "tree" => leaks(&args, false),
        "history" => leaks(&args, true),
        "rust" => rust(&args),
        "shell" => shell(&args),
        "--version" | "version" => {
            println!("reticence {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        "--help" | "help" => {
            println!("{USAGE}");
            Ok(true)
        }
        other => Err(format!("unknown command {other}\n{USAGE}")),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("reticence: error: {e}");
            ExitCode::from(2)
        }
    }
}
