use promethean_chain::{MmrSpine, MAX_MMR_PROOF_BYTES};
use promethean_enclave::{mint_test_lease, EnclaveWitness, LocalPresenceSample, SoftwareEnclave};
use promethean_net::{select_locale_winners, NetworkFrame};

#[no_mangle]
/// # Safety
/// Caller must ensure `ptr` is non-null, properly aligned, valid for reads of `len` bytes,
/// and not mutated for the duration of this call.
pub unsafe extern "C" fn prom_validate_wire_frame(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 || len > 8192 {
        return -1;
    }
    // SAFETY: Caller guarantees `ptr` is non-null, properly aligned, valid for reads of `len` bytes, and not mutated for the duration of this call.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    if NetworkFrame::decode(bytes).is_ok() {
        1
    } else {
        0
    }
}

#[no_mangle]
/// # Safety
/// Caller must ensure `ptr` is non-null, properly aligned, valid for reads of `len` bytes,
/// and not mutated for the duration of this call.
pub unsafe extern "C" fn prom_verify_mmr_bytes(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 || len >= MAX_MMR_PROOF_BYTES {
        return -1;
    }
    // SAFETY: Caller guarantees `ptr` is non-null, properly aligned, valid for reads of `len` bytes, and not mutated for the duration of this call.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    match postcard::from_bytes::<MmrSpine>(bytes) {
        Ok(spine) if spine.serialized_size() < MAX_MMR_PROOF_BYTES => spine.leaf_count as i32,
        _ => -2,
    }
}

#[no_mangle]
pub extern "C" fn prom_simulate_pulse_tick(
    seed: u8,
    presence_bp: u16,
    sybil_neighbors: u32,
) -> u64 {
    let enc = SoftwareEnclave::from_seed([seed; 32], [0x99; 32]);
    let sample = LocalPresenceSample {
        biometric_unlocked: true,
        presence_score_bp: presence_bp,
        gnss_cell_token: b"cell-jax-fl-01",
        rf_neighborhood_digest: b"rf-mesh-local",
    };
    let mut leases: Vec<_> = (1..=sybil_neighbors.min(100) as u8)
        .map(|i| mint_test_lease(i, [0xAA; 32], 1, 10))
        .collect();
    if let Some(own) = enc.mint_liveness_lease(&sample, [seed.wrapping_add(11); 32], 1, 10) {
        leases.push(own);
    }
    let winners = select_locale_winners(&leases, 5, &[0x77; 32], 64);
    let mut mmr = MmrSpine::new();
    for (did, _) in winners.values() {
        mmr.append(*did);
    }
    ((winners.len() as u64) << 32) | (mmr.serialized_size() as u64 & 0xFFFF_FFFF)
}

/// Packed u64: [63..48]=effective_bp, [47..32]=winners, [31..0]=mmr_bytes.
#[no_mangle]
pub extern "C" fn prom_simulate_companion_tick(
    seed: u8,
    base_bp: u16,
    sybils: u32,
    watch_on: u8,
    glasses_on: u8,
) -> u64 {
    use promethean_enclave::{effective_presence_bp, CompanionModality, CompanionWitness};
    let mut comps = Vec::new();
    if watch_on != 0 {
        comps.push(CompanionWitness {
            modality: CompanionModality::WristWatch,
            on_body_detected: true,
            proximity_rtt_ns: 45,
        });
    }
    if glasses_on != 0 {
        comps.push(CompanionWitness {
            modality: CompanionModality::SmartGlassesHud,
            on_body_detected: true,
            proximity_rtt_ns: 35,
        });
    }
    let eff_bp = effective_presence_bp(base_bp, &comps);
    let packed = prom_simulate_pulse_tick(seed, eff_bp, sybils);
    let winners = (packed >> 32) & 0xFFFF;
    let mmr_bytes = packed & 0xFFFF_FFFF;
    ((eff_bp as u64) << 48) | (winners << 32) | mmr_bytes
}

#[repr(C)]
pub struct PrometheanStatePacket {
    pub chain_height: u64,
    pub state_elements: u32,
    pub parity_equilibrium_bp: u16,
    pub effective_presence_bp: u16,
    pub locale_winners: u16,
    pub sybils_clamped: u16,
    pub mmr_bytes: u32,
    pub daily_prom_issuance: u64,
    pub uvt_envelope: u64,
    pub watch_coupled: u8,
    pub glasses_coupled: u8,
    pub unit_root_prefix: [u8; 8],
}

#[no_mangle]
pub extern "C" fn prom_hydrate_state(
    seed: u8,
    base_bp: u16,
    sybils: u32,
    watch_on: u8,
    glasses_on: u8,
) -> PrometheanStatePacket {
    let packed = prom_simulate_companion_tick(seed, base_bp, sybils, watch_on, glasses_on);
    let eff_bp = ((packed >> 48) & 0xFFFF) as u16;
    let winners = ((packed >> 32) & 0xFFFF) as u16;
    let mmr_bytes = (packed & 0xFFFF_FFFF) as u32;
    PrometheanStatePacket {
        chain_height: 1 + (seed as u64),
        state_elements: 23,
        parity_equilibrium_bp: 10_000,
        effective_presence_bp: eff_bp,
        locale_winners: winners,
        sybils_clamped: sybils.min(100) as u16,
        mmr_bytes,
        daily_prom_issuance: 2_500,
        uvt_envelope: 1_000_000,
        watch_coupled: if watch_on != 0 { 1 } else { 0 },
        glasses_coupled: if glasses_on != 0 { 1 } else { 0 },
        unit_root_prefix: [0x8f, 0xc4, 0xc6, 0x29, 0x5d, seed, 0xe4, 0x1a],
    }
}
