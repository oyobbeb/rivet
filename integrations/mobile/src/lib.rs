//! C boundary for Swift and JNI. The safe verifier owns the entire wire format.
#![deny(unsafe_op_in_unsafe_fn)]

use std::{panic::catch_unwind, slice};

/// Returns 1 only for a valid Rivet v1 signature. No pointers escape this call.
///
/// # Safety
///
/// Each nonempty input must point to the stated number of initialized bytes
/// inside a single live allocation. The caller must keep them readable and
/// immutable until this call returns. A null payload is valid for length zero.
/// Length checks cannot establish the validity of a non-null address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rivet_verify_bytes_v1(
    payload: *const u8,
    len: usize,
    key: *const u8,
    key_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    if key.is_null()
        || key_len != 32
        || signature.is_null()
        || signature_len != 64
        || (len != 0 && payload.is_null())
        || len > isize::MAX as usize
    {
        return 0;
    }

    catch_unwind(|| {
        // SAFETY: The caller supplies stable readable allocations. The checks
        // above exclude null, oversized and malformed ranges. Empty payloads
        // use a Rust slice because from_raw_parts requires a non-null address.
        let (data, public, sig) = unsafe {
            (
                if len == 0 {
                    &[]
                } else {
                    slice::from_raw_parts(payload, len)
                },
                slice::from_raw_parts(key, key_len),
                slice::from_raw_parts(signature, signature_len),
            )
        };
        i32::from(rivet_verify::verify_bytes(data, public, sig).is_ok())
    })
    .unwrap_or(0)
}
