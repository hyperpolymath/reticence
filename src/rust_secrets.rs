// SPDX-License-Identifier: MPL-2.0
//! The `scan / rust-secrets` check: hard-coded credential literals in `.rs`
//! files.
//!
//! Patterns and exemptions are those of the rsr-template-repo inline job. The
//! warn-until date in that job (2026-08-21) has passed, so every finding now
//! blocks, inside `./src` or not; this port has no warn branch.

use crate::config::compile;
use regex::bytes::Regex;
use std::fs;
use std::path::Path;

const PATTERNS: &[&str] = &[
    r#"(const|static)[[:space:]]+(mut[[:space:]]+)?[A-Za-z0-9_]*SECRET[A-Za-z0-9_]*[[:space:]]*(:[^=]*)?=[[:space:]]*b?"[^"]{8,}""#,
    r#"(const|static)[[:space:]]+(mut[[:space:]]+)?[A-Za-z0-9_]*KEY[A-Za-z0-9_]*[[:space:]]*(:[^=]*)?=[[:space:]]*b?"[a-zA-Z0-9]{16,}""#,
    r#"(const|static)[[:space:]]+(mut[[:space:]]+)?[A-Za-z0-9_]*TOKEN[A-Za-z0-9_]*[[:space:]]*(:[^=]*)?=[[:space:]]*b?"[^"]{8,}""#,
    r#"(let|static)[[:space:]]+(mut[[:space:]]+)?[a-z0-9_]*api_key[a-z0-9_]*[[:space:]]*(:[^=]*)?=[[:space:]]*b?"[^"]{8,}""#,
    r#"HMAC.*"[a-fA-F0-9]{32,}""#,
    r#"[a-z0-9_]*password[a-z0-9_]*[[:space:]]*(:[^=]*)?=[[:space:]]*b?"[^"]{8,}""#,
];

/// Exemptions match the value or an explicit pragma, never a path.
const EXEMPT: &[&str] = &[
    // comment lines
    r"^[[:space:]]*(//|/\*|\*)",
    // the value is read from the environment
    r"=[^;]*(env::var|env::var_os|std::env|env!\(|option_env!\(|from_env|dotenv)",
    // the value is a URL
    r#"=[[:space:]]*b?"(https?|wss?|ftp)://"#,
    // inline pragma
    r"scanner-allow:[[:space:]]*rust-secrets",
];

const SKIP_DIRS: &[&str] = &[".git", "target", "vendor"];

fn rust_files(dir: &Path, rel: &str, out: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let kind = e.file_type().map_err(|err| format!("{name}: {err}"))?;
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if kind.is_dir() && !SKIP_DIRS.contains(&name.as_str()) {
            rust_files(&e.path(), &child, out)?;
        } else if kind.is_file() && name.ends_with(".rs") {
            out.push(child);
        }
    }
    Ok(())
}

fn has_cargo_toml(dir: &Path, top: bool) -> Result<bool, String> {
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name();
        let kind = e.file_type().map_err(|e| e.to_string())?;
        if kind.is_file() && name == "Cargo.toml" {
            return Ok(true);
        }
        if kind.is_dir()
            && name != ".git"
            && !(top && name == "target")
            && has_cargo_toml(&e.path(), false)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `file:line` of every hit. `None` when the tree has no Cargo.toml.
pub fn scan(source: &Path) -> Result<Option<Vec<(String, usize)>>, String> {
    if !has_cargo_toml(source, true)? {
        return Ok(None);
    }
    let patterns: Vec<Regex> = PATTERNS
        .iter()
        .map(|p| compile(p))
        .collect::<Result<_, _>>()?;
    let exempt: Vec<Regex> = EXEMPT
        .iter()
        .map(|p| compile(p))
        .collect::<Result<_, _>>()?;
    let mut files = Vec::new();
    rust_files(source, "", &mut files)?;
    let mut hits = Vec::new();
    for rel in files {
        let data = fs::read(source.join(&rel)).map_err(|e| format!("{rel}: {e}"))?;
        for (i, line) in data.split(|b| *b == b'\n').enumerate() {
            if patterns.iter().any(|p| p.is_match(line)) && !exempt.iter().any(|x| x.is_match(line))
            {
                hits.push((rel.clone(), i + 1));
            }
        }
    }
    Ok(Some(hits))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(line: &str) -> bool {
        let p: Vec<Regex> = PATTERNS.iter().map(|x| compile(x).unwrap()).collect();
        let x: Vec<Regex> = EXEMPT.iter().map(|x| compile(x).unwrap()).collect();
        p.iter().any(|r| r.is_match(line.as_bytes()))
            && !x.iter().any(|r| r.is_match(line.as_bytes()))
    }

    // Lines are assembled at run time so this file does not trip the scan.
    #[test]
    fn flags_literals() {
        let q = '"';
        assert!(check(&format!(
            "const API_{}: &str = {q}abcdefgh12{q};",
            "TOKEN"
        )));
        assert!(check(&format!(
            "static AUTH_{}: &str = {q}{}{q};",
            "KEY",
            "A".repeat(20)
        )));
        assert!(check(&format!(
            "let db_{} = {q}hunter2hunter2{q};",
            "password"
        )));
    }

    #[test]
    fn exempts_env_url_comment_pragma() {
        let q = '"';
        assert!(!check(&format!(
            "const API_{}: &str = env!({q}NAME_OF_VAR{q});",
            "TOKEN"
        )));
        assert!(!check(&format!(
            "const AUTH_{}: &str = {q}https://example.org/a{q};",
            "TOKEN"
        )));
        assert!(!check(&format!(
            "// const API_{}: &str = {q}abcdefgh12{q};",
            "TOKEN"
        )));
        assert!(!check(&format!(
            "const API_{}: &str = {q}abcdefgh12{q}; // scanner-allow: rust-secrets",
            "TOKEN"
        )));
    }

    #[test]
    fn short_values_pass() {
        let q = '"';
        assert!(!check(&format!(
            "const API_{}: &str = {q}short{q};",
            "TOKEN"
        )));
    }
}
