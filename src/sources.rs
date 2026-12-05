// SPDX-License-Identifier: MPL-2.0
//! Where text comes from: the working tree, or the added lines of git history.

use crate::config::Config;
use crate::detect::{detect, Fragment};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

/// A finding as reported: never the secret, only where it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Report {
    pub commit: String,
    pub file: String,
    pub rule: String,
    pub line: usize,
}

impl Report {
    /// The gitleaks fingerprint. It can be pasted into `.gitleaksignore`.
    pub fn fingerprint(&self) -> String {
        if self.commit.is_empty() {
            format!("{}:{}:{}", self.file, self.rule, self.line)
        } else {
            format!("{}:{}:{}:{}", self.commit, self.file, self.rule, self.line)
        }
    }
}

/// Fingerprints listed in `<source>/.gitleaksignore`.
pub struct Ignore(HashSet<String>);

impl Ignore {
    pub fn load(source: &Path) -> Result<Ignore, String> {
        let path = source.join(".gitleaksignore");
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Ignore(
                text.lines()
                    .map(|l| l.trim_end_matches('\r').to_string())
                    .collect(),
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ignore(HashSet::new())),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Gitleaks checks the path-only fingerprint first, then the commit one.
    pub fn hides(&self, r: &Report) -> bool {
        let global = format!("{}:{}:{}", r.file, r.rule, r.line);
        self.0.contains(&global) || (!r.commit.is_empty() && self.0.contains(&r.fingerprint()))
    }
}

/// Git's own test for binary content: a NUL byte in the first 8000 bytes.
pub fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(8000)].contains(&0)
}

/// Every regular file under `source`, as a `/`-separated relative path.
/// `.git` directories and symbolic links are skipped, as gitleaks does.
pub fn walk(source: &Path) -> Result<Vec<String>, String> {
    fn go(dir: &Path, rel: &str, out: &mut Vec<String>) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().map_err(|e| format!("{name}: {e}"))?;
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if kind.is_dir() {
                if name != ".git" {
                    go(&entry.path(), &child, out)?;
                }
            } else if kind.is_file() {
                out.push(child);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    go(source, "", &mut out)?;
    Ok(out)
}

/// Scan the files in the working tree.
pub fn scan_tree(cfg: &Config, source: &Path, max_mb: usize) -> Result<Vec<Report>, String> {
    let mut reports = Vec::new();
    for rel in walk(source)? {
        let full = source.join(&rel);
        let size = fs::metadata(&full)
            .map_err(|e| format!("{rel}: {e}"))?
            .len();
        if max_mb > 0 && size / 1_000_000 > max_mb as u64 {
            continue;
        }
        let data = fs::read(&full).map_err(|e| format!("{rel}: {e}"))?;
        if is_binary(&data) {
            continue;
        }
        let frag = Fragment {
            raw: &data,
            path: &rel,
            commit: "",
        };
        for f in detect(cfg, &frag, max_mb) {
            reports.push(Report {
                commit: String::new(),
                file: rel.clone(),
                rule: f.rule,
                line: f.line0 + 1,
            });
        }
    }
    Ok(reports)
}

/// Undo git's C-style quoting of an unusual path.
fn unquote(s: &str) -> String {
    let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) else {
        return s.to_string();
    };
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let c = bytes[i + 1];
            if c.is_ascii_digit() && i + 3 < bytes.len() {
                let oct = &inner[i + 1..i + 4];
                if let Ok(v) = u8::from_str_radix(oct, 8) {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
            out.push(match c {
                b'n' => b'\n',
                b't' => b'\t',
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'r' => b'\r',
                b'v' => 11,
                other => other,
            });
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The new-file start line of a `@@ -a,b +c,d @@` header.
fn hunk_start(header: &str) -> Option<usize> {
    let plus = header.split(' ').find(|w| w.starts_with('+'))?;
    plus[1..].split(',').next()?.parse().ok()
}

struct Hunk {
    commit: String,
    path: String,
    start: usize,
    raw: Vec<u8>,
}

/// Parse `git log -p` output and hand each hunk's added lines to `each`.
/// Binary and deleted files are skipped, as gitleaks does.
///
/// Each commit starts with a `\x01<sha>` line of our own format. Gitleaks
/// 8.18.4 parses git's default header instead and, where a commit with no
/// diff (a merge, an empty commit) comes just before another in log order,
/// it drops the second commit's patch or credits it to the first. Measured
/// on the gitleaks repository's own history: 13 findings dropped, 1 moved.
fn read_patches(input: impl Read, mut each: impl FnMut(&Hunk)) -> Result<(), String> {
    let mut reader = BufReader::new(input);
    let mut line = Vec::new();
    let mut commit = String::new();
    let mut path: Option<String> = None;
    let mut skip_file = false;
    let mut in_hunk = false;
    let mut hunk: Option<Hunk> = None;

    let flush = |h: &mut Option<Hunk>, each: &mut dyn FnMut(&Hunk)| {
        if let Some(h) = h.take() {
            if !h.raw.is_empty() {
                each(&h);
            }
        }
    };

    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("reading git log: {e}"))?;
        if n == 0 {
            break;
        }
        let body = line.strip_suffix(b"\n").unwrap_or(&line);
        if let Some(sha) = body.strip_prefix(b"\x01") {
            flush(&mut hunk, &mut each);
            commit = String::from_utf8_lossy(sha).into_owned();
            path = None;
            in_hunk = false;
            continue;
        }
        if body.starts_with(b"diff --git ") {
            flush(&mut hunk, &mut each);
            path = None;
            skip_file = false;
            in_hunk = false;
            continue;
        }
        if !in_hunk {
            if body.starts_with(b"deleted file mode")
                || body.starts_with(b"Binary files ")
                || body.starts_with(b"GIT binary patch")
            {
                skip_file = true;
            } else if let Some(p) = body.strip_prefix(b"+++ ") {
                let p = unquote(&String::from_utf8_lossy(p));
                path = if p == "/dev/null" {
                    None
                } else {
                    Some(p.strip_prefix("b/").unwrap_or(&p).to_string())
                };
            }
        }
        if body.starts_with(b"@@ ") {
            flush(&mut hunk, &mut each);
            in_hunk = true;
            let header = String::from_utf8_lossy(body);
            let start = hunk_start(&header).ok_or_else(|| format!("bad hunk header: {header}"))?;
            hunk = match (&path, skip_file) {
                (Some(p), false) => Some(Hunk {
                    commit: commit.clone(),
                    path: p.clone(),
                    start,
                    raw: Vec::new(),
                }),
                _ => None,
            };
            continue;
        }
        if in_hunk {
            if let (Some(h), Some(added)) = (hunk.as_mut(), body.strip_prefix(b"+")) {
                h.raw.extend_from_slice(added);
                h.raw.push(b'\n');
            }
        }
    }
    flush(&mut hunk, &mut each);
    Ok(())
}

/// Refuse a shallow clone: its history scan would pass without looking.
pub fn require_full_history(source: &Path) -> Result<(), String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(source)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .map_err(|e| format!("running git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "false" => Ok(()),
        _ => Err("the clone is shallow; refusing a history scan that cannot see history".into()),
    }
}

/// Scan the lines each commit adds. `log_opts` is split on spaces and passed
/// to `git log`, as with gitleaks `--log-opts`. With none, every ref is
/// scanned with `--full-history --all`.
pub fn scan_history(
    cfg: &Config,
    source: &Path,
    log_opts: &str,
    max_mb: usize,
) -> Result<Vec<Report>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(source).args([
        "-c",
        "core.quotePath=false",
        "log",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format=%x01%H",
    ]);
    let opts: Vec<&str> = log_opts.split_whitespace().collect();
    if opts.is_empty() {
        cmd.args(["--full-history", "--all"]);
    } else {
        cmd.args(&opts);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("running git log: {e}"))?;
    let stdout = child.stdout.take().ok_or("git log: no stdout pipe")?;
    let stderr = child.stderr.take().ok_or("git log: no stderr pipe")?;
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut s);
        s
    });

    let mut reports = Vec::new();
    let parsed = read_patches(stdout, |h| {
        if cfg.allowlist.commit_allowed(&h.commit) {
            return;
        }
        let frag = Fragment {
            raw: &h.raw,
            path: &h.path,
            commit: &h.commit,
        };
        for f in detect(cfg, &frag, max_mb) {
            let line = if f.file_level {
                f.line0
            } else {
                f.line0 + h.start
            };
            reports.push(Report {
                commit: h.commit.clone(),
                file: h.path.clone(),
                rule: f.rule,
                line,
            });
        }
    });
    let status = child
        .wait()
        .map_err(|e| format!("waiting for git log: {e}"))?;
    let err_text = err_reader.join().unwrap_or_default();
    parsed?;
    if !status.success() {
        return Err(format!("git log failed: {}", err_text.trim()));
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git runs")
            .status
            .success();
        assert!(ok, "git {args:?}");
    }

    /// A secret added and then deleted is gone from the tree but still in
    /// history, on the line where it was added.
    #[test]
    fn history_finds_a_deleted_secret() {
        let dir = std::env::temp_dir().join(format!("reticence-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        let leak = format!(
            "intro\naws_id = {}\n",
            ["AK", "IA", "QYLPMN5HHHFPZAM2"].concat()
        );
        fs::write(dir.join("notes.txt"), leak).unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "add"]);
        fs::write(dir.join("notes.txt"), "intro\n").unwrap();
        git(&dir, &["commit", "-q", "-am", "remove"]);

        let cfg = Config::default_rules().unwrap();
        assert!(scan_tree(&cfg, &dir, 5).unwrap().is_empty());
        let found = scan_history(&cfg, &dir, "", 5).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (
                found[0].file.as_str(),
                found[0].rule.as_str(),
                found[0].line
            ),
            ("notes.txt", "aws-access-token", 2)
        );
        assert_eq!(found[0].commit.len(), 40);
        // A range that holds only the removal finds nothing.
        assert!(scan_history(&cfg, &dir, "HEAD~1..HEAD", 5)
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_hunks_and_skips_deletes_and_binaries() {
        let log = b"\x01aaa\n\
diff --git a/x.txt b/x.txt\n\
--- a/x.txt\n\
+++ b/x.txt\n\
@@ -1,0 +3,2 @@\n\
+one\n\
++++ two\n\
@@ -9 +11 @@\n\
-gone\n\
+three\n\
diff --git a/old b/old\n\
deleted file mode 100644\n\
--- a/old\n\
+++ /dev/null\n\
@@ -1 +0,0 @@\n\
-bye\n\
diff --git a/b.bin b/b.bin\n\
Binary files /dev/null and b/b.bin differ\n\
\x01bbb\n\
diff --git \"a/sp ace\" \"b/sp ace\"\n\
+++ \"b/sp ace\"\n\
@@ -0,0 +1 @@\n\
+four\n";
        let mut seen = Vec::new();
        read_patches(&log[..], |h| {
            seen.push((
                h.commit.clone(),
                h.path.clone(),
                h.start,
                String::from_utf8_lossy(&h.raw).into_owned(),
            ))
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                ("aaa".into(), "x.txt".into(), 3, "one\n+++ two\n".into()),
                ("aaa".into(), "x.txt".into(), 11, "three\n".into()),
                ("bbb".into(), "sp ace".into(), 1, "four\n".into()),
            ]
        );
    }

    #[test]
    fn unquotes_octal_paths() {
        assert_eq!(unquote("\"a\\303\\251\""), "a\u{e9}");
        assert_eq!(unquote("plain"), "plain");
    }

    #[test]
    fn fingerprints() {
        let mut r = Report {
            commit: String::new(),
            file: "a/b".into(),
            rule: "r".into(),
            line: 4,
        };
        assert_eq!(r.fingerprint(), "a/b:r:4");
        r.commit = "c".into();
        assert_eq!(r.fingerprint(), "c:a/b:r:4");
    }
}
