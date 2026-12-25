use ed25519_dalek::{Signer, SigningKey};
use promethean_chain::{DidCommitment, LocaleCommitment};
use promethean_net::LivenessLease;
use sha2::{Digest, Sha256};

pub const MIN_PRESENCE_SCORE_BP: u16 = 6500;

pub struct LocalPresenceSample<'a> {
    pub biometric_unlocked: bool,
    pub presence_score_bp: u16,
    pub gnss_cell_token: &'a [u8],
    pub rf_neighborhood_digest: &'a [u8],
}

pub trait EnclaveWitness {
    fn did_commitment(&self) -> DidCommitment;
    fn mint_liveness_lease(
        &self,
        sample: &LocalPresenceSample<'_>,
        vrf_pk: [u8; 32],
        issued: u64,
        ttl: u64,
    ) -> Option<LivenessLease>;
}

pub struct SoftwareEnclave {
    sk: SigningKey,
    did: DidCommitment,
    salt: [u8; 32],
}

impl SoftwareEnclave {
    pub fn from_seed(seed: [u8; 32], salt: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let mut h = Sha256::new();
        h.update(b"PROM_DID_V1");
        h.update(sk.verifying_key().to_bytes());
        Self {
            sk,
            did: h.finalize().into(),
            salt,
        }
    }
}

impl EnclaveWitness for SoftwareEnclave {
    fn did_commitment(&self) -> DidCommitment {
        self.did
    }
    fn mint_liveness_lease(
        &self,
        s: &LocalPresenceSample<'_>,
        vrf_pk: [u8; 32],
        issued: u64,
        ttl: u64,
    ) -> Option<LivenessLease> {
        if !s.biometric_unlocked || s.presence_score_bp < MIN_PRESENCE_SCORE_BP {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"PROM_LOCALE_V1");
        h.update(self.salt);
        h.update(s.gnss_cell_token);
        h.update(s.rf_neighborhood_digest);
        let mut l = LivenessLease {
            did_commitment: self.did,
            locale_commitment: h.finalize().into(),
            enclave_pubkey: self.sk.verifying_key().to_bytes(),
            ephemeral_vrf_pubkey: vrf_pk,
            issued_tick: issued,
            expiry_tick: issued.saturating_add(ttl),
            signature: Vec::new(),
        };
        l.signature = self.sk.sign(&l.payload()).to_bytes().to_vec();
        Some(l)
    }
}

pub fn mint_test_lease(seed: u8, locale: LocaleCommitment, issued: u64, ttl: u64) -> LivenessLease {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let mut did = [0u8; 32];
    did[0] = seed;
    let mut l = LivenessLease {
        did_commitment: did,
        locale_commitment: locale,
        enclave_pubkey: sk.verifying_key().to_bytes(),
        ephemeral_vrf_pubkey: [seed.wrapping_add(99); 32],
        issued_tick: issued,
        expiry_tick: issued + ttl,
        signature: Vec::new(),
    };
    l.signature = sk.sign(&l.payload()).to_bytes().to_vec();
    l
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionModality {
    WristWatch,
    SmartGlassesAudio,
    SmartGlassesHud,
}

pub struct CompanionWitness {
    pub modality: CompanionModality,
    pub on_body_detected: bool,
    pub proximity_rtt_ns: u32,
}

pub fn effective_presence_bp(base_bp: u16, companions: &[CompanionWitness]) -> u16 {
    let mut bonus: u16 = 0;
    for c in companions {
        if c.on_body_detected && c.proximity_rtt_ns <= 150 {
            bonus = bonus.saturating_add(match c.modality {
                CompanionModality::WristWatch => 650,
                CompanionModality::SmartGlassesAudio | CompanionModality::SmartGlassesHud => 500,
            });
        }
    }
    base_bp.saturating_add(bonus).min(10_000)
}

use promethean_net::{commit_entropy_window, EntryPolicy, GateState, PromGate};

/// Fuses local presence sample + companion witnesses into a compact entropy commitment $C_{X,t}$.
pub fn commit_local_entropy(
    sample: &LocalPresenceSample<'_>,
    companions: &[CompanionWitness],
    epoch: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(sample.gnss_cell_token);
    h.update(sample.rf_neighborhood_digest);
    h.update(sample.presence_score_bp.to_le_bytes());
    h.update([u8::from(sample.biometric_unlocked)]);
    for c in companions {
        h.update([c.modality as u8, u8::from(c.on_body_detected)]);
        h.update(c.proximity_rtt_ns.to_le_bytes());
    }
    let fused: [u8; 32] = h.finalize().into();
    commit_entropy_window(&fused, epoch)
}

/// Evaluates the local attestation gate contract (`/depthos/prom/gate`).
pub fn evaluate_prom_gate(
    sample: &LocalPresenceSample<'_>,
    companions: &[CompanionWitness],
    epoch: u64,
    connected: bool,
    liveness_continuation: bool,
    entry_policy: EntryPolicy,
) -> PromGate {
    let score = effective_presence_bp(sample.presence_score_bp, companions);
    let state = if sample.biometric_unlocked && score >= MIN_PRESENCE_SCORE_BP {
        GateState::LiveAuthenticated
    } else {
        GateState::NotLiveUnauthenticated
    };
    PromGate {
        state,
        connected,
        epoch,
        proof_digest: commit_local_entropy(sample, companions, epoch),
        liveness_continuation,
        entry_policy,
    }
}
