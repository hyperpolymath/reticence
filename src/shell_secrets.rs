// SPDX-License-Identifier: MPL-2.0
//! The `scan / shell-secrets` check: provider token shapes and quoted
//! credential assignments in any tracked text file.
//!
//! Patterns and path exclusions are those of the rsr-template-repo inline
//! job, which ran `git grep -IlE`. The value classes exclude `$`, so
//! `="${VAR}"` never matches. Only file names are reported.

use crate::config::compile;
use crate::sources::is_binary;
use std::fs;
use std::path::Path;
use std::process::Command;

const PROVIDER: &str = r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----";
const ASSIGN: &str = r#"[A-Z_]*(TOKEN|API_KEY|SECRET)[A-Z_]*=["'][A-Za-z0-9_./+=-]{16,}["']|PASS[W]ORD=["'][^"'$]{6,}["']"#;

/// Intentional scanner rules and adversarial test fixtures.
const EXCLUDE: &str = r"^(\.github/hooks/scan-secrets\.sh|\.github/workflows/secret-scanner\.yml|\.machine_readable/testing/adversarial-content\.k9\.ncl|tests/)";

/// Tracked files that hold a match, in `git ls-files` order.
pub fn scan(source: &Path) -> Result<Vec<String>, String> {
    let re = compile(&format!("({PROVIDER}|{ASSIGN})"))?;
    let exclude = compile(EXCLUDE)?;
    let out = Command::new("git")
        .arg("-C")
        .arg(source)
        .args(["ls-files", "-z"])
        .output()
        .map_err(|e| format!("running git ls-files: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut hits = Vec::new();
    for raw in out.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        let rel = String::from_utf8_lossy(raw).into_owned();
        let full = source.join(&rel);
        // A tracked path can be absent from the tree, or be a directory
        // (a submodule); git grep reads neither.
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let data = fs::read(&full).map_err(|e| format!("{rel}: {e}"))?;
        if is_binary(&data) {
            continue;
        }
        // One line at a time, as grep reads: a class must not span lines.
        if data.split(|b| *b == b'\n').any(|l| re.is_match(l)) && !exclude.is_match(rel.as_bytes())
        {
            hits.push(rel);
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(line: &str) -> bool {
        compile(&format!("({PROVIDER}|{ASSIGN})"))
            .unwrap()
            .is_match(line.as_bytes())
    }

    // Lines are assembled at run time so this file does not trip the scan.
    #[test]
    fn provider_shapes() {
        assert!(hit(&["gh", "p_", &"a1".repeat(18)].concat()));
        assert!(hit(&["AK", "IA", "QYLPMN5HHHFPZAM2"].concat()));
        assert!(hit(&["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat()));
    }

    #[test]
    fn assignments() {
        assert!(hit(&format!("API_{}='{}'", "TOKEN", "x".repeat(20))));
        assert!(hit(&format!("PASS{}=\"hunter22\"", "WORD")));
        assert!(!hit(&format!("API_{}=\"${}VAR{}\"", "TOKEN", "{", "}")));
        assert!(!hit(&format!("PASS{}=\"$VAR\"", "WORD")));
    }

    #[test]
    fn classes_do_not_span_lines() {
        let text = format!("PASS{}=\"abc\ndefgh\"", "WORD");
        let re = compile(&format!("({PROVIDER}|{ASSIGN})")).unwrap();
        assert!(!text
            .as_bytes()
            .split(|b| *b == b'\n')
            .any(|l| re.is_match(l)));
    }
}
