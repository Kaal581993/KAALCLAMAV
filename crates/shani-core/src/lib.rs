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

/// Return true if `target` resolves strictly inside `workspace` without `..` traversal.
pub fn is_within_workspace(workspace: &str, target: &str) -> bool {
    if workspace.is_empty() || target.is_empty() {
        return false;
    }
    if target.split(['/', '\\']).any(|seg| seg == "..") {
        return false;
    }
    let norm_ws = workspace.trim_end_matches(['/', '\\']);
    if target == norm_ws {
        return true;
    }
    if let Some(rest) = target.strip_prefix(norm_ws) {
        return rest.starts_with('/') || rest.starts_with('\\');
    }
    false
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
        assert!(!is_within_workspace("/home/u/proj", "/home/u/proj-evil/a.rs"));
        assert!(!is_within_workspace("/home/u/proj", "/home/u/proj/../secret"));
        assert!(!is_within_workspace("/home/u/proj", "/etc/passwd"));
    }
}
