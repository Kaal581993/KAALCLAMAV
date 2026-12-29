//! C ABI for `src/algorithms.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

mod __rust_anything_c_abi {

    /// A `const` byte pointer and its length as a slice; empty for `NULL` or a zero length.
    pub(super) fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return &[];
        }

        // SAFETY: the C API passes `len` readable bytes at `ptr` that stay valid for the call;
        // NULL and lengths above `isize::MAX` are handled above.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }

    /// A C length as `usize`; a negative length is zero.
    pub(super) fn len<T: TryInto<usize>>(n: T) -> usize {
        n.try_into().unwrap_or(0)
    }
}

/// `uint64_t kc_hash_bytes(const void *data, size_t n)` (`src/algorithms.c:6`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn kc_hash_bytes(data: *const std::ffi::c_void, n: usize) -> u64 {
    port::kc_hash_bytes(crate::__rust_anything_c_abi::bytes(
        data.cast::<u8>(),
        crate::__rust_anything_c_abi::len(n),
    ))
}

/// `kc_hash_bytes` as `rust_anything_kc_hash_bytes`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_kc_hash_bytes(data: *const std::ffi::c_void, n: usize) -> u64 {
    port::kc_hash_bytes(crate::__rust_anything_c_abi::bytes(
        data.cast::<u8>(),
        crate::__rust_anything_c_abi::len(n),
    ))
}
