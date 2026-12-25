use promethean_chain::{MmrSpine, MAX_MMR_PROOF_BYTES};

#[no_mangle]
/// # Safety
/// Caller must ensure `ptr` is non-null, properly aligned, valid for reads of `len` bytes,
/// and not mutated for the duration of this call.
pub unsafe extern "C" fn prom_verify_mmr_checkpoint(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 || len >= MAX_MMR_PROOF_BYTES {
        return -1;
    }
    // SAFETY: Caller guarantees `ptr` is non-null, properly aligned, valid for reads of `len` bytes, and not mutated for the duration of this call.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    match postcard::from_bytes::<MmrSpine>(bytes) {
        Ok(spine) if spine.serialized_size() < MAX_MMR_PROOF_BYTES => 1,
        _ => 0,
    }
}
