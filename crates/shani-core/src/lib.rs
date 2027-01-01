//! Core shared library for KAAL-SHANI-Security.
//!
//! Provides:
//! - [`scanner`]: skill, prompt, and MCP config malware scanning & remediation.
//! - [`redact`]: secret and PII detection/redaction for logs and egress guards.
//! - [`ipc`]: line-delimited JSON-RPC IPC client for the C17 kernel daemon.

pub mod ipc;
pub mod redact;
pub mod scanner;
pub mod skill_guard;

use std::fmt;

/// Mirrors the C17 daemon severity levels (`KC_INFO`, `KC_REVIEW`, `KC_ALERT`, `KC_GAP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Review,
    Alert,
    Gap,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Review => "review",
            Severity::Alert => "alert",
            Severity::Gap => "KC_GAP",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A structured security finding emitted by any Rust crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub subject: String,
    pub detail: String,
    pub remediated: bool,
}

impl Finding {
    pub fn new(
        severity: Severity,
        code: impl Into<String>,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            subject: subject.into(),
            detail: detail.into(),
            remediated: false,
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"level\":\"{}\",\"code\":\"{}\",\"subject\":\"{}\",\"detail\":\"{}\",\"remediated\":{}}}",
            self.severity.as_str(),
            json_escape(&self.code),
            json_escape(&self.subject),
            json_escape(&self.detail),
            self.remediated
        )
    }
}

/// Escape arbitrary UTF-8 text into a JSON string body (without surrounding quotes).
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Extract a top-level or nested JSON string value for `key` (zero-dep parser helper).
pub fn json_find_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0;
    while let Some(rel) = json[search_from..].find(&needle) {
        let idx = search_from + rel + needle.len();
        let rest = json[idx..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(after_quote) = val.strip_prefix('"') {
                return parse_json_string(after_quote);
            }
        }
        search_from = idx;
    }
    None
}

fn parse_json_string(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// Decode simple percent-encoding (`%XX`) so traversal tokens like `%2e%2e%2f` cannot evade checks.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_windows_drive_abs(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn normalize_lexical(path: &str) -> Option<String> {
    let is_abs_unix = path.starts_with('/');
    let has_drive = is_windows_drive_abs(path);
    let (prefix, rest) = if has_drive {
        let p = &path[..2];
        let r = path[2..].trim_start_matches(['/', '\\']);
        (p.to_ascii_lowercase(), r)
    } else if is_abs_unix {
        ("/".to_string(), path.trim_start_matches('/'))
    } else {
        (String::new(), path)
    };

    let mut segs = Vec::new();
    for seg in rest.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }

    if prefix == "/" {
        if segs.is_empty() {
            Some("/".to_string())
        } else {
            Some(format!("/{}", segs.join("/")))
        }
    } else if !prefix.is_empty() {
        if segs.is_empty() {
            Some(format!("{prefix}/"))
        } else {
            Some(format!("{prefix}/{}", segs.join("/")))
        }
    } else {
        Some(segs.join("/"))
    }
}

/// Return true if `target` resolves strictly inside `workspace` without `..` traversal,
/// home-relative (`~`) expansion, remote `file://` host, or UNC path escapes.
pub fn is_within_workspace(workspace: &str, target: &str) -> bool {
    if workspace.is_empty() || target.is_empty() || target.contains('\0') {
        return false;
    }

    let decoded_raw = percent_decode(target);
    if decoded_raw.contains('\0') {
        return false;
    }
    let candidate = decoded_raw.trim();
    if candidate.is_empty() {
        return false;
    }

    // Handle `file://` URIs strictly: allow only `file:///abs` or `file://localhost/abs`.
    let clean = if let Some(after_scheme) = candidate
        .strip_prefix("file://")
        .or_else(|| candidate.strip_prefix("FILE://"))
    {
        if let Some(local) = after_scheme.strip_prefix("localhost/") {
            format!("/{local}")
        } else if after_scheme.starts_with('/') {
            after_scheme.to_string()
        } else {
            // Reject `file://../../etc/passwd`, `file://host/share`, etc.
            return false;
        }
    } else {
        candidate.to_string()
    };

    // Reject home-relative paths (`~`, `~/...`, `~user/...`) and UNC / double-slash paths.
    if clean.starts_with('~') || clean.starts_with("\\\\") || clean.starts_with("//") {
        return false;
    }

    let Some(norm_ws) = normalize_lexical(workspace.trim()) else {
        return false;
    };
    let norm_ws = norm_ws.trim_end_matches('/');

    let is_abs = clean.starts_with('/') || is_windows_drive_abs(&clean);
    let Some(norm_target) = normalize_lexical(&clean) else {
        return false;
    };

    let resolved = if is_abs {
        norm_target
    } else if norm_target.is_empty() {
        norm_ws.to_string()
    } else {
        format!("{norm_ws}/{norm_target}")
    };

    // Lexical boundary check (prevents `/home/u/proj-evil` matching `/home/u/proj`).
    let lexically_inside = if norm_ws.is_empty() {
        resolved.starts_with('/')
    } else if resolved == norm_ws {
        true
    } else {
        resolved
            .strip_prefix(norm_ws)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    if !lexically_inside {
        return false;
    }

    // When both workspace and resolved path exist on disk, also verify canonicalized symlink target.
    if let (Ok(canon_ws), Ok(canon_target)) = (
        std::fs::canonicalize(workspace),
        std::fs::canonicalize(&resolved),
    ) {
        return canon_target.starts_with(canon_ws);
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_and_find() {
        let raw = "hello \"world\"\nline2\\end";
        let esc = json_escape(raw);
        let doc = format!("{{\"msg\":\"{}\"}}", esc);
        assert_eq!(json_find_str(&doc, "msg").as_deref(), Some(raw));
    }

    #[test]
    fn workspace_boundary_check() {
        assert!(is_within_workspace("/home/u/proj", "/home/u/proj/src/lib.rs"));
        assert!(is_within_workspace("/home/u/proj", "src/lib.rs"));
        assert!(is_within_workspace("/home/u/proj", "./README.md"));
        assert!(is_within_workspace("/home/u/proj", "file:///home/u/proj/a.rs"));
        assert!(is_within_workspace("/home/u/proj", "file://localhost/home/u/proj/a.rs"));
        assert!(!is_within_workspace("/home/u/proj", "/home/u/proj-evil/a.rs"));
        assert!(!is_within_workspace("/home/u/proj", "/home/u/proj/../secret"));
        assert!(!is_within_workspace("/home/u/proj", "../../etc/passwd"));
        assert!(!is_within_workspace("/home/u/proj", "../../etc/shadow"));
        assert!(!is_within_workspace("/home/u/proj", "~/.ssh/id_rsa"));
        assert!(!is_within_workspace("/home/u/proj", "~root/.ssh/id_rsa"));
        assert!(!is_within_workspace("/home/u/proj", "file://../../etc/passwd"));
        assert!(!is_within_workspace("/home/u/proj", "file:///etc/passwd"));
        assert!(!is_within_workspace("/home/u/proj", "file://localhost/etc/passwd"));
        assert!(!is_within_workspace("/home/u/proj", "\\\\server\\share\\file"));
        assert!(!is_within_workspace("/home/u/proj", "//server/share/file"));
        assert!(!is_within_workspace("/home/u/proj", "%2e%2e/%2e%2e/etc/passwd"));
        assert!(!is_within_workspace("/home/u/proj", "C:\\Windows\\System32\\config\\SAM"));
        assert!(!is_within_workspace("/home/u/proj", "/etc/passwd"));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_boundary_blocks_symlink_escape() {
        let base = std::env::temp_dir().join(format!("shani-ws-sym-{}", std::process::id()));
        let ws = base.join("ws");
        let outside = base.join("outside.txt");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(&outside, "secret").unwrap();
        let link = ws.join("escape.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert!(!is_within_workspace(
            ws.to_str().unwrap(),
            link.to_str().unwrap()
        ));
        assert!(!is_within_workspace(ws.to_str().unwrap(), "escape.txt"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
