// SPDX-License-Identifier: MPL-2.0
//! Match one fragment of text against a config.
//!
//! This follows gitleaks 8.18.4 `detect/detect.go`: keyword prefilter, rule
//! and global allowlists, secret groups, stopwords, the entropy floor, the
//! digit check for `generic*` rules, the `gitleaks:allow` line marker, and
//! the pass that drops a generic finding when a specific rule found the same
//! secret on the same line.
//!
//! Two deliberate differences, neither of which hides a finding gitleaks
//! reports. First, the line of a match on a last line with no
//! trailing newline is that line alone. Gitleaks 8.18.4 takes the text from
//! the start of the fragment there, so a `gitleaks:allow` anywhere earlier in
//! a file can hide such a finding. Second, history marks each commit
//! explicitly (see `sources.rs`), so the patch of a commit that follows a
//! merge or an empty commit is neither lost nor credited to the wrong commit.

use crate::config::{Config, Rule, Target};

const ALLOW_MARKER: &[u8] = b"gitleaks:allow";

/// A piece of text to scan: a whole file, or the added lines of one hunk.
pub struct Fragment<'a> {
    pub raw: &'a [u8],
    pub path: &'a str,
    pub commit: &'a str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub rule: String,
    /// Zero-based line within the fragment. The caller turns it into a file
    /// line.
    pub line0: usize,
    /// True for a path-only rule: the file itself is the finding.
    pub file_level: bool,
    /// Kept only to compare findings. Never printed.
    pub secret: Vec<u8>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

fn trim_newlines(mut s: &[u8]) -> &[u8] {
    while let [b'\n', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b'\n'] = s {
        s = rest;
    }
    s
}

/// Shannon entropy over characters, divided by the byte length, as gitleaks
/// computes it.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let text = String::from_utf8_lossy(data);
    let mut counts: Vec<(char, usize)> = Vec::new();
    for c in text.chars() {
        match counts.iter_mut().find(|(k, _)| *k == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    let inv = 1.0 / data.len() as f64;
    counts
        .iter()
        .map(|(_, n)| {
            let p = *n as f64 * inv;
            -p * p.log2()
        })
        .sum()
}

/// Zero-based line of `start` and the byte span of the lines the match
/// covers. A match that starts on a newline belongs to the next line, as in
/// gitleaks.
fn location(raw: &[u8], newlines: &[usize], start: usize, end: usize) -> (usize, usize, usize) {
    let line0 = newlines.partition_point(|&p| p <= start);
    let line_start = if line0 == 0 { 0 } else { newlines[line0 - 1] };
    let after = newlines.partition_point(|&p| p < end);
    let line_end = newlines.get(after).copied().unwrap_or(raw.len()).max(end);
    (line0, line_start, line_end)
}

fn detect_rule(
    cfg: &Config,
    rule: &Rule,
    frag: &Fragment,
    newlines: &[usize],
    max_mb: usize,
    out: &mut Vec<Finding>,
) {
    if rule.allowlist.commit_allowed(frag.commit) || rule.allowlist.path_allowed(frag.path) {
        return;
    }
    if let Some(path_re) = &rule.path {
        let hit = path_re.is_match(frag.path.as_bytes());
        if rule.regex.is_none() {
            if hit {
                out.push(Finding {
                    rule: rule.id.clone(),
                    line0: 0,
                    file_level: true,
                    secret: Vec::new(),
                });
            }
            return;
        }
        if !hit {
            return;
        }
    }
    let Some(re) = &rule.regex else { return };
    if max_mb > 0 && frag.raw.len() / 1_000_000 > max_mb {
        return;
    }

    for m in re.find_iter(frag.raw) {
        let matched = trim_newlines(&frag.raw[m.start()..m.end()]);
        let (line0, ls, le) = location(frag.raw, newlines, m.start(), m.end());
        let line = &frag.raw[ls..le];
        if contains(line, ALLOW_MARKER) {
            continue;
        }

        let mut secret = matched;
        let caps = re.captures(matched);
        if rule.secret_group == 0 {
            if re.captures_len() == 2 {
                if let Some(c) = &caps {
                    secret = c.get(1).map_or(&b""[..], |g| g.as_bytes());
                }
            }
        } else {
            let Some(c) = &caps else { continue };
            secret = c.get(rule.secret_group).map_or(&b""[..], |g| g.as_bytes());
        }

        let pick = |t: Target| match t {
            Target::Secret => secret,
            Target::Match => matched,
            Target::Line => line,
        };
        if rule.allowlist.regex_allowed(pick(rule.allowlist.target))
            || cfg.allowlist.regex_allowed(pick(cfg.allowlist.target))
        {
            continue;
        }
        if rule.allowlist.has_stopword(secret) || cfg.allowlist.has_stopword(secret) {
            continue;
        }
        if rule.entropy != 0.0 {
            if entropy(secret) <= rule.entropy {
                continue;
            }
            // Gitleaks 8.18.4 counts only 1-9 as digits here, not 0. Kept so
            // that the estate sees the same findings after the switch.
            if rule.id.starts_with("generic") && !secret.iter().any(|b| (b'1'..=b'9').contains(b)) {
                continue;
            }
        }
        out.push(Finding {
            rule: rule.id.clone(),
            line0,
            file_level: false,
            secret: secret.to_vec(),
        });
    }
}

/// All findings in one fragment, after the generic-rule pass.
pub fn detect(cfg: &Config, frag: &Fragment, max_mb: usize) -> Vec<Finding> {
    if !frag.path.is_empty()
        && (cfg.allowlist.path_allowed(frag.path) || cfg.path.as_deref() == Some(frag.path))
    {
        return Vec::new();
    }
    let newlines: Vec<usize> = frag
        .raw
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i)
        .collect();
    let lower = frag.raw.to_ascii_lowercase();

    let mut found = Vec::new();
    for rule in &cfg.rules {
        if rule.keywords.is_empty() || rule.keywords.iter().any(|k| contains(&lower, k.as_bytes()))
        {
            detect_rule(cfg, rule, frag, &newlines, max_mb, &mut found);
        }
    }

    let is_generic = |id: &str| id.to_ascii_lowercase().contains("generic");
    found
        .iter()
        .filter(|f| {
            !is_generic(&f.rule)
                || !found.iter().any(|g| {
                    g.line0 == f.line0
                        && g.rule != f.rule
                        && !is_generic(&g.rule)
                        && contains(&g.secret, &f.secret)
                })
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn scan(text: &str) -> Vec<Finding> {
        let cfg = Config::default_rules().unwrap();
        detect(
            &cfg,
            &Fragment {
                raw: text.as_bytes(),
                path: "a.txt",
                commit: "",
            },
            5,
        )
    }

    // Fixtures are assembled at run time so that no scanner, ours included,
    // finds a credential in this source file.
    fn aws_id() -> String {
        ["AK", "IA", "QYLPMN5HHHFPZAM2"].concat()
    }

    #[test]
    fn finds_aws_key_on_right_line() {
        let text = format!("one\ntwo\naws_id = {}\n", aws_id());
        let f = scan(&text);
        assert!(
            f.iter()
                .any(|x| x.rule == "aws-access-token" && x.line0 == 2),
            "{f:?}"
        );
    }

    #[test]
    fn allow_marker_suppresses() {
        let text = format!(
            "aws_id = {} # {}\n",
            aws_id(),
            ["gitleaks", ":allow"].concat()
        );
        assert!(scan(&text).is_empty());
    }

    #[test]
    fn allow_marker_on_other_line_does_not_suppress_last_line() {
        let text = format!(
            "# {}\naws_id = {}",
            ["gitleaks", ":allow"].concat(),
            aws_id()
        );
        assert_eq!(scan(&text).len(), 1);
    }

    #[test]
    fn generic_needs_entropy_and_a_digit() {
        let low = format!("{} = \"{}\"\n", "api_key", "aaaaaaaaaaaaaaaa");
        assert!(scan(&low).is_empty());
        let no_digit = format!(
            "{} = \"{}\"\n",
            "api_key",
            ["qwErtYui", "OpasDfgH"].concat()
        );
        assert!(scan(&no_digit).is_empty());
        // As in gitleaks 8.18.4, a zero does not count as a digit.
        let only_zero = format!(
            "{} = \"{}\"\n",
            "api_key",
            ["qwErtYui", "OpasDf0H"].concat()
        );
        assert!(scan(&only_zero).is_empty());
        let real = format!(
            "{} = \"{}\"\n",
            "api_key",
            ["q8Er7Yu1", "Op4sDfgH", "2kLz"].concat()
        );
        let f = scan(&real);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule, "generic-api-key");
    }

    #[test]
    fn generic_yields_to_specific_rule() {
        let text = format!("{} = \"{}\"\n", "aws_key", aws_id());
        let f = scan(&text);
        assert!(f.iter().all(|x| x.rule != "generic-api-key"), "{f:?}");
        assert!(f.iter().any(|x| x.rule == "aws-access-token"));
    }

    #[test]
    fn global_path_allowlist_skips_file() {
        let cfg = Config::default_rules().unwrap();
        let text = format!("aws_id = {}\n", aws_id());
        let frag = Fragment {
            raw: text.as_bytes(),
            path: "node_modules/x.js",
            commit: "",
        };
        assert!(detect(&cfg, &frag, 5).is_empty());
    }

    #[test]
    fn entropy_matches_gitleaks() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(b"aaaa"), 0.0);
        assert!((entropy(b"ab") - 1.0).abs() < 1e-12);
    }

    #[test]
    fn location_counts_lines_like_gitleaks() {
        let raw = b"ab\ncd\nef";
        let nl = [2, 5];
        assert_eq!(location(raw, &nl, 0, 1).0, 0);
        assert_eq!(location(raw, &nl, 3, 4), (1, 2, 5));
        assert_eq!(location(raw, &nl, 6, 8), (2, 5, 8));
        // A match that starts on a newline belongs to the next line.
        assert_eq!(location(raw, &nl, 2, 4).0, 1);
    }
}
