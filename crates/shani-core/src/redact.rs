//! Secret and PII detector/redactor (pure std, zero regex bloat).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionHit {
    pub kind: &'static str,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub text: String,
    pub hits: Vec<RedactionHit>,
}

/// Redact known API keys, tokens, PEM private keys, Bearer headers, emails, and SSN-like patterns.
pub fn redact_secrets(input: &str) -> RedactionResult {
    let mut text = input.to_string();
    let mut hits = Vec::new();

    // 1. PEM private key blocks
    let pem_count = redact_pem_blocks(&mut text);
    if pem_count > 0 {
        hits.push(RedactionHit {
            kind: "private_key_pem",
            count: pem_count,
        });
    }

    // 2. Bearer tokens
    let bearer_count = redact_after_prefix(&mut text, "Bearer ", "[REDACTED_BEARER]", 12);
    if bearer_count > 0 {
        hits.push(RedactionHit {
            kind: "bearer_token",
            count: bearer_count,
        });
    }

    // 3. Well-known API key prefixes
    let prefixes: &[(&str, &str, usize, &str)] = &[
        ("AKIA", "[REDACTED_AWS_KEY]", 20, "aws_access_key"),
        ("ASIA", "[REDACTED_AWS_STS_KEY]", 20, "aws_sts_key"),
        ("ghp_", "[REDACTED_GH_TOKEN]", 24, "github_token"),
        ("gho_", "[REDACTED_GH_TOKEN]", 24, "github_oauth_token"),
        ("github_pat_", "[REDACTED_GH_PAT]", 30, "github_pat"),
        ("sk-ant-", "[REDACTED_ANTHROPIC_KEY]", 20, "anthropic_api_key"),
        ("sk-", "[REDACTED_API_KEY]", 24, "api_key_sk"),
        ("AIza", "[REDACTED_GOOGLE_KEY]", 30, "google_api_key"),
        ("xoxb-", "[REDACTED_SLACK_TOKEN]", 20, "slack_bot_token"),
    ];
    for &(prefix, replacement, min_len, kind) in prefixes {
        let count = redact_token_prefix(&mut text, prefix, replacement, min_len);
        if count > 0 {
            hits.push(RedactionHit { kind, count });
        }
    }

    // 4. Emails (PII)
    let email_count = redact_emails(&mut text);
    if email_count > 0 {
        hits.push(RedactionHit {
            kind: "email_pii",
            count: email_count,
        });
    }

    // 5. SSN-like patterns (NNN-NN-NNNN)
    let ssn_count = redact_ssns(&mut text);
    if ssn_count > 0 {
        hits.push(RedactionHit {
            kind: "ssn_pii",
            count: ssn_count,
        });
    }

    RedactionResult { text, hits }
}

/// Returns true if any secret or PII pattern is detected in `input`.
pub fn contains_secret_or_pii(input: &str) -> bool {
    !redact_secrets(input).hits.is_empty()
}

fn redact_pem_blocks(text: &mut String) -> usize {
    let mut count = 0;
    loop {
        let Some(start) = text.find("-----BEGIN ") else {
            break;
        };
        let Some(header_end_rel) = text[start..].find("-----") else {
            break;
        };
        let header_line_end = text[start + header_end_rel..]
            .find('\n')
            .map(|r| start + header_end_rel + r)
            .unwrap_or(text.len());
        if !text[start..header_line_end].contains("PRIVATE KEY") {
            break;
        }
        let end_marker = "-----END ";
        let end = if let Some(rel) = text[header_line_end..].find(end_marker) {
            let e_start = header_line_end + rel;
            text[e_start..]
                .find("-----")
                .and_then(|r1| text[e_start + r1 + 5..].find("-----").map(|r2| e_start + r1 + 5 + r2 + 5))
                .unwrap_or(text.len())
        } else {
            text.len()
        };
        text.replace_range(start..end, "[REDACTED_PRIVATE_KEY]");
        count += 1;
    }
    count
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn redact_token_prefix(text: &mut String, prefix: &str, replacement: &str, min_len: usize) -> usize {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0;
    let mut count = 0;
    let bytes = text.as_bytes();
    while let Some(rel) = text[idx..].find(prefix) {
        let start = idx + rel;
        let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let mut end = start + prefix.len();
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        let tok_len = end - start;
        if prev_ok && tok_len >= min_len {
            out.push_str(&text[idx..start]);
            out.push_str(replacement);
            idx = end;
            count += 1;
        } else {
            out.push_str(&text[idx..start + prefix.len()]);
            idx = start + prefix.len();
        }
    }
    if count > 0 {
        out.push_str(&text[idx..]);
        *text = out;
    }
    count
}

fn redact_after_prefix(
    text: &mut String,
    prefix: &str,
    replacement: &str,
    min_tok_len: usize,
) -> usize {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0;
    let mut count = 0;
    let bytes = text.as_bytes();
    while let Some(rel) = text[idx..].find(prefix) {
        let start = idx + rel + prefix.len();
        let mut end = start;
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        if end - start >= min_tok_len {
            out.push_str(&text[idx..start]);
            out.push_str(replacement);
            idx = end;
            count += 1;
        } else {
            out.push_str(&text[idx..start]);
            idx = start;
        }
    }
    if count > 0 {
        out.push_str(&text[idx..]);
        *text = out;
    }
    count
}

fn redact_emails(text: &mut String) -> usize {
    let mut count = 0;
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '=' | ':')
    }) {
        let trimmed = token.trim_end_matches(|c: char| {
            c.is_whitespace()
                || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '=' | ':')
        });
        let suffix = &token[trimmed.len()..];
        if let Some((local, domain)) = trimmed.split_once('@') {
            let valid = !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
            if valid {
                out.push_str("[REDACTED_EMAIL]");
                out.push_str(suffix);
                count += 1;
                continue;
            }
        }
        out.push_str(token);
    }
    if count > 0 {
        *text = out;
    }
    count
}

fn redact_ssns(text: &mut String) -> usize {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return 0;
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut count = 0;
    while i + 11 <= bytes.len() {
        let s = &bytes[i..i + 11];
        let shape = s[3] == b'-'
            && s[6] == b'-'
            && s[0..3].iter().all(|b| b.is_ascii_digit())
            && s[4..6].iter().all(|b| b.is_ascii_digit())
            && s[7..11].iter().all(|b| b.is_ascii_digit());
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let right_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_alphanumeric();
        if shape && left_ok && right_ok {
            out.push_str("[REDACTED_SSN]");
            i += 11;
            count += 1;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    if count > 0 {
        out.push_str(&text[i..]);
        *text = out;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_keys_emails_and_ssn() {
        let sample = "key=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghijklmnop email=alice@example.org ssn=123-45-6789";
        let res = redact_secrets(sample);
        assert!(!res.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!res.text.contains("ghp_1234567890abcdefghijklmnop"));
        assert!(!res.text.contains("alice@example.org"));
        assert!(!res.text.contains("123-45-6789"));
        assert!(res.hits.len() >= 4);
    }

    #[test]
    fn redacts_pem_private_key() {
        let pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\nsuffix";
        let res = redact_secrets(pem);
        assert!(res.text.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(!res.text.contains("MIIEpAIBAAKCAQEA"));
    }

    #[test]
    fn clean_text_unchanged() {
        let s = "normal diagnostic message with no secrets";
        let res = redact_secrets(s);
        assert_eq!(res.text, s);
        assert!(res.hits.is_empty());
    }
}
