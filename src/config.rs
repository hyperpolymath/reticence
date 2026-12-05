// SPDX-License-Identifier: MPL-2.0
//! Gitleaks-format configuration: rules, allowlists and `[extend]`.
//!
//! The semantics follow gitleaks 8.18.4 (`config/config.go`), the version the
//! estate pinned before reticence. A repository config may extend a second
//! file, which may extend the built-in default rules: two levels in all.

use regex::bytes::{Regex, RegexBuilder};
use std::fs;
use std::path::Path;

/// The gitleaks 8.18.4 default rules, unmodified. MIT licence, see
/// `src/rules/gitleaks/LICENSE`.
pub const DEFAULT_CONFIG: &str = include_str!("rules/gitleaks/gitleaks.toml");

const MAX_EXTEND_DEPTH: u32 = 2;

/// Compile a pattern with byte semantics and ASCII classes, which is how
/// Go's RE2 reads the same pattern.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(64 << 20)
        .dfa_size_limit(64 << 20)
        .build()
        .map_err(|e| format!("invalid regex {pattern:?}: {e}"))
}

/// What an allowlist `regexes` entry is tested against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Target {
    #[default]
    Secret,
    Match,
    Line,
}

#[derive(Debug, Default)]
pub struct Allowlist {
    pub target: Target,
    pub regexes: Vec<Regex>,
    pub paths: Vec<Regex>,
    pub commits: Vec<String>,
    pub stopwords: Vec<String>,
}

impl Allowlist {
    pub fn commit_allowed(&self, commit: &str) -> bool {
        !commit.is_empty() && self.commits.iter().any(|c| c == commit)
    }

    pub fn path_allowed(&self, path: &str) -> bool {
        self.paths.iter().any(|r| r.is_match(path.as_bytes()))
    }

    pub fn regex_allowed(&self, text: &[u8]) -> bool {
        self.regexes.iter().any(|r| r.is_match(text))
    }

    pub fn has_stopword(&self, secret: &[u8]) -> bool {
        let lower = secret.to_ascii_lowercase();
        self.stopwords
            .iter()
            .any(|w| contains(&lower, w.to_ascii_lowercase().as_bytes()))
    }
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub regex: Option<Regex>,
    pub path: Option<Regex>,
    pub secret_group: usize,
    pub entropy: f64,
    /// Lower-cased. An empty list means the rule always runs.
    pub keywords: Vec<String>,
    pub allowlist: Allowlist,
}

#[derive(Debug, Default)]
pub struct Config {
    /// The file this config came from, as given. That file is never scanned.
    pub path: Option<String>,
    pub rules: Vec<Rule>,
    pub allowlist: Allowlist,
}

impl Config {
    /// The built-in default rules on their own.
    pub fn default_rules() -> Result<Config, String> {
        parse(DEFAULT_CONFIG, 1, "built-in default")
    }

    pub fn load(path: &str) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut cfg = parse(&text, 0, path)?;
        cfg.path = Some(path.to_string());
        Ok(cfg)
    }

    /// Add rules this config lacks and append allowlists, as gitleaks does.
    /// Stopwords and the regex target of the base allowlist are not merged.
    fn extend(&mut self, other: Config) {
        let mut added = false;
        for rule in other.rules {
            if !self.rules.iter().any(|r| r.id == rule.id) {
                self.rules.push(rule);
                added = true;
            }
        }
        if added {
            self.rules.sort_by(|a, b| a.id.cmp(&b.id));
        }
        self.allowlist.commits.extend(other.allowlist.commits);
        self.allowlist.paths.extend(other.allowlist.paths);
        self.allowlist.regexes.extend(other.allowlist.regexes);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

fn strings(v: Option<&toml::Value>, what: &str) -> Result<Vec<String>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{what}: expected strings"))
            })
            .collect(),
        Some(_) => Err(format!("{what}: expected an array")),
    }
}

fn number(v: Option<&toml::Value>, what: &str) -> Result<f64, String> {
    match v {
        None => Ok(0.0),
        Some(toml::Value::Float(f)) => Ok(*f),
        Some(toml::Value::Integer(i)) => Ok(*i as f64),
        Some(_) => Err(format!("{what}: expected a number")),
    }
}

fn allowlist(v: Option<&toml::Value>, what: &str) -> Result<Allowlist, String> {
    let Some(v) = v else {
        return Ok(Allowlist::default());
    };
    let t = v
        .as_table()
        .ok_or_else(|| format!("{what}: allowlist must be a table"))?;
    let target = match t.get("regexTarget").and_then(|x| x.as_str()) {
        None | Some("") | Some("secret") => Target::Secret,
        Some("match") => Target::Match,
        Some("line") => Target::Line,
        Some(other) => return Err(format!("{what}: unknown regexTarget {other:?}")),
    };
    let compile_all = |key: &str| -> Result<Vec<Regex>, String> {
        strings(t.get(key), &format!("{what}.{key}"))?
            .iter()
            .map(|p| compile(p))
            .collect()
    };
    Ok(Allowlist {
        target,
        regexes: compile_all("regexes")?,
        paths: compile_all("paths")?,
        commits: strings(t.get("commits"), what)?,
        stopwords: strings(t.get("stopwords"), what)?,
    })
}

fn rule(v: &toml::Value, origin: &str) -> Result<Rule, String> {
    let t = v
        .as_table()
        .ok_or_else(|| format!("{origin}: each [[rules]] entry must be a table"))?;
    let id = t
        .get("id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("{origin}: a rule has no id"))?
        .to_string();
    let what = format!("{origin}: rule {id}");
    let text = |key: &str| {
        t.get(key)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
    };
    let regex = text("regex").map(compile).transpose()?;
    let path = text("path").map(compile).transpose()?;
    let secret_group = match t.get("secretGroup") {
        None => 0,
        Some(toml::Value::Integer(i)) if *i >= 0 => *i as usize,
        Some(_) => return Err(format!("{what}: secretGroup must be a whole number")),
    };
    if let Some(re) = &regex {
        if secret_group > re.captures_len() - 1 {
            return Err(format!(
                "{what}: secretGroup {secret_group} is past the last group"
            ));
        }
    }
    Ok(Rule {
        regex,
        path,
        secret_group,
        entropy: number(t.get("entropy"), &what)?,
        keywords: strings(t.get("keywords"), &what)?
            .into_iter()
            .map(|k| k.to_ascii_lowercase())
            .collect(),
        allowlist: allowlist(t.get("allowlist"), &what)?,
        id,
    })
}

fn parse(text: &str, depth: u32, origin: &str) -> Result<Config, String> {
    let table: toml::Table = text.parse().map_err(|e| format!("{origin}: {e}"))?;
    let mut rules = Vec::new();
    match table.get("rules") {
        None => {}
        Some(toml::Value::Array(items)) => {
            for item in items {
                let r = rule(item, origin)?;
                // A later rule with the same id replaces an earlier one.
                rules.retain(|x: &Rule| x.id != r.id);
                rules.push(r);
            }
        }
        Some(_) => return Err(format!("{origin}: rules must be an array of tables")),
    }
    let mut cfg = Config {
        path: None,
        rules,
        allowlist: allowlist(table.get("allowlist"), origin)?,
    };

    if depth < MAX_EXTEND_DEPTH {
        if let Some(ext) = table.get("extend").and_then(|x| x.as_table()) {
            let use_default = ext.get("useDefault").and_then(|x| x.as_bool()) == Some(true);
            let path = ext.get("path").and_then(|x| x.as_str()).unwrap_or("");
            if use_default && !path.is_empty() {
                return Err(format!("{origin}: extend sets both path and useDefault"));
            }
            if use_default {
                cfg.extend(parse(DEFAULT_CONFIG, depth + 1, "built-in default")?);
            } else if !path.is_empty() {
                let found = if Path::new(path).exists() {
                    path.to_string()
                } else {
                    // Fall back to a path relative to the extending file.
                    Path::new(origin)
                        .parent()
                        .map(|d| d.join(path).to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.to_string())
                };
                let text = fs::read_to_string(&found)
                    .map_err(|e| format!("{origin}: extend path {path}: {e}"))?;
                cfg.extend(parse(&text, depth + 1, &found)?);
            }
        }
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_all_compile() {
        let cfg = Config::default_rules().expect("default config parses");
        assert_eq!(cfg.rules.len(), 173);
        assert!(cfg.rules.iter().any(|r| r.id == "generic-api-key"));
    }

    #[test]
    fn extend_use_default_adds_rules_and_allowlists() {
        let base = "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''x\\.lock$''']\n";
        let cfg = parse(base, 0, "test").unwrap();
        assert_eq!(cfg.rules.len(), 173);
        assert!(cfg.allowlist.path_allowed("a/x.lock"));
        // The default global allowlist is appended, not dropped.
        assert!(cfg.allowlist.path_allowed("node_modules/a.js"));
    }

    #[test]
    fn extend_depth_stops_at_two() {
        // depth 2 must not extend again.
        let cfg = parse("[extend]\nuseDefault = true\n", 2, "test").unwrap();
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn both_extend_forms_are_refused() {
        let err = parse("[extend]\nuseDefault = true\npath = 'x'\n", 0, "t").unwrap_err();
        assert!(err.contains("both"));
    }
}
