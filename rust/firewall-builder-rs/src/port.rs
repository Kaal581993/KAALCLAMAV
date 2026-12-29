//! The Rust port of `src/net/firewall_builder.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Port of `bool kaal_fw_validate_ip_or_cidr(const char *ip)` (`src/net/firewall_builder.c:43`).
///
/// `ip`: the bytes of the C string, without its NUL; `None` for `NULL`.
pub fn kaal_fw_validate_ip_or_cidr(ip: Option<&[u8]>) -> bool {
    let Some(bytes) = ip else {
        return false;
    };
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let mut has_slash = false;
    for &b in bytes {
        if b == b'/' {
            if has_slash {
                return false;
            }
            has_slash = true;
        } else if !b.is_ascii_hexdigit() && b != b'.' && b != b':' {
            return false;
        }
    }
    true
}
