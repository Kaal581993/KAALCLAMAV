//! The Rust port of `src/rules/ransomware_guard.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Port of `double kaal_shannon_entropy(const uint8_t *buf, size_t len)` (`src/rules/ransomware_guard.c:42`).
///
/// `buf`: the bytes the C code reads, as long as its length parameter says.
pub fn kaal_shannon_entropy(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in buf {
        counts[usize::from(b)] += 1;
    }
    let mut entropy = 0.0;
    let total = buf.len() as f64;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = (count as f64) / total;
        entropy -= p * p.log2();
    }
    entropy
}
