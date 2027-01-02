//! The Rust port of `src/net/firewall_builder.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// Port of `bool kaal_fw_validate_ip_or_cidr(const char *ip)` (`src/net/firewall_builder.c:43`).
///
/// Strictly validates IPv4/IPv6 addresses and optional CIDR prefix lengths (`0..=32` / `0..=128`).
/// `ip`: the bytes of the C string, without its NUL; `None` for `NULL`.
pub fn kaal_fw_validate_ip_or_cidr(ip: Option<&[u8]>) -> bool {
    let Some(bytes) = ip else {
        return false;
    };
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let (addr_str, prefix_opt) = match s.split_once('/') {
        Some((a, p)) => {
            if p.is_empty() || p.contains('/') || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            // Reject leading zeros on multi-digit prefix (e.g. "/08")
            if p.len() > 1 && p.starts_with('0') {
                return false;
            }
            let Ok(prefix) = p.parse::<u8>() else {
                return false;
            };
            (a, Some(prefix))
        }
        None => (s, None),
    };
    if addr_str.parse::<Ipv4Addr>().is_ok() {
        return prefix_opt.is_none_or(|p| p <= 32);
    }
    if addr_str.parse::<Ipv6Addr>().is_ok() {
        return prefix_opt.is_none_or(|p| p <= 128);
    }
    false
}
