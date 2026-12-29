//! The Rust port of `src/algorithms.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Port of `uint64_t kc_hash_bytes(const void *data, size_t n)` (`src/algorithms.c:6`).
///
/// `data`: the bytes the C code reads, as long as its length parameter says.
pub fn kc_hash_bytes(data: &[u8]) -> u64 {
    let mut h: u64 = 14_695_981_039_346_656_037;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211);
    }
    h
}
