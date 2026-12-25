#![no_std]
extern crate alloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    DuplicateAssetId,
    SupplyInvariantViolated,
    ZeroSwapAmount,
    SwapExceedsSupplyInvariant,
    State(&'static str),
}

impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DuplicateAssetId => write!(f, "duplicate asset_id"),
            Self::SupplyInvariantViolated => write!(f, "supply invariant violated"),
            Self::ZeroSwapAmount => write!(f, "zero swap amount"),
            Self::SwapExceedsSupplyInvariant => write!(f, "swap exceeds supply invariant"),
            Self::State(msg) => write!(f, "state error: {msg}"),
        }
    }
}

impl core::error::Error for ChainError {}
use alloc::{collections::BTreeMap, vec::Vec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];
pub type DidCommitment = Hash32;
pub type LocaleCommitment = Hash32;
pub const MAX_MMR_PROOF_BYTES: usize = 4096;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MmrSpine {
    pub leaf_count: u64,
    pub peaks: Vec<Hash32>,
}

impl MmrSpine {
    pub fn new() -> Self {
        Self {
            leaf_count: 0,
            peaks: Vec::new(),
        }
    }
    pub fn append(&mut self, leaf: Hash32) -> Hash32 {
        let (mut cur, mut n) = (leaf, self.leaf_count);
        while (n & 1) == 1 {
            if let Some(l) = self.peaks.pop() {
                let mut h = Sha256::new();
                h.update(b"PROM_MMR_NODE_V1");
                h.update(l);
                h.update(cur);
                cur = h.finalize().into();
            }
            n >>= 1;
        }
        self.peaks.push(cur);
        self.leaf_count += 1;
        self.root()
    }
    pub fn root(&self) -> Hash32 {
        let mut h = Sha256::new();
        h.update(b"PROM_MMR_ROOT_V1");
        h.update(self.leaf_count.to_le_bytes());
        for p in &self.peaks {
            h.update(p);
        }
        h.finalize().into()
    }
    pub fn serialized_size(&self) -> usize {
        postcard::to_allocvec(self)
            .map(|v| v.len())
            .unwrap_or(usize::MAX)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetEnvelope {
    pub asset_id: Hash32,
    pub supply_invariant: u128,
    pub controller_did: DidCommitment,
    pub compliance_rule_hash: Hash32,
    pub atomic_swap_hook: Hash32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubClusterCommitment {
    pub cluster_id: Hash32,
    pub asset_id: Hash32,
    pub locked_supply: u128,
    pub sub_mmr_root: Hash32,
    pub conservation_proof: Hash32,
    pub epoch: u64,
}

#[derive(Debug, Default, Clone)]
pub struct HolographicLedger {
    pub spine: MmrSpine,
    pub assets: BTreeMap<Hash32, AssetEnvelope>,
    pub subclusters: BTreeMap<Hash32, SubClusterCommitment>,
    pub prom_balances: BTreeMap<DidCommitment, u128>,
    pub issuance_rollover: u128,
}

impl HolographicLedger {
    pub fn register_asset(&mut self, env: AssetEnvelope) -> Result<Hash32, ChainError> {
        if self.assets.contains_key(&env.asset_id) {
            return Err(ChainError::DuplicateAssetId);
        }
        let bytes = postcard::to_allocvec(&env).map_err(|_| ChainError::State("encode error"))?;
        let leaf: Hash32 = Sha256::digest(&bytes).into();
        self.assets.insert(env.asset_id, env);
        Ok(self.spine.append(leaf))
    }

    pub fn commit_subcluster(&mut self, sc: SubClusterCommitment) -> Result<Hash32, ChainError> {
        let env = self
            .assets
            .get(&sc.asset_id)
            .ok_or(ChainError::State("unknown asset_id"))?;
        if sc.locked_supply > env.supply_invariant {
            return Err(ChainError::SupplyInvariantViolated);
        }
        let bytes = postcard::to_allocvec(&sc).map_err(|_| ChainError::State("encode error"))?;
        let leaf: Hash32 = Sha256::digest(&bytes).into();
        self.subclusters.insert(sc.cluster_id, sc);
        Ok(self.spine.append(leaf))
    }

    pub fn settle_daily_issuance(
        &mut self,
        daily_mint: u128,
        active_dids: &[DidCommitment],
    ) -> u128 {
        let pool = daily_mint.saturating_add(self.issuance_rollover);
        if active_dids.is_empty() {
            self.issuance_rollover = pool;
            return 0;
        }
        let per_human = pool / active_dids.len() as u128;
        self.issuance_rollover = pool % active_dids.len() as u128;
        for did in active_dids {
            *self.prom_balances.entry(*did).or_insert(0) += per_human;
        }
        per_human
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ledger_enforces_supply_and_equal_issuance() {
        let mut ledger = HolographicLedger::default();
        let env = AssetEnvelope {
            asset_id: [1; 32],
            supply_invariant: 1000,
            controller_did: [2; 32],
            compliance_rule_hash: [3; 32],
            atomic_swap_hook: [4; 32],
        };
        ledger.register_asset(env).unwrap();
        let bad_sc = SubClusterCommitment {
            cluster_id: [9; 32],
            asset_id: [1; 32],
            locked_supply: 1001,
            sub_mmr_root: [5; 32],
            conservation_proof: [6; 32],
            epoch: 1,
        };
        assert!(ledger.commit_subcluster(bad_sc).is_err());
        let reward = ledger.settle_daily_issuance(100, &[[0xA; 32], [0xB; 32], [0xC; 32]]);
        assert_eq!((reward, ledger.issuance_rollover), (33, 1));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AtomicSwapTransition {
    pub swap_id: Hash32,
    pub asset_a: Hash32,
    pub amount_a: u128,
    pub asset_b: Hash32,
    pub amount_b: u128,
    pub hook_proof: Hash32,
}

impl HolographicLedger {
    pub fn execute_atomic_swap(
        &mut self,
        swap: &AtomicSwapTransition,
    ) -> Result<Hash32, ChainError> {
        let a = self
            .assets
            .get(&swap.asset_a)
            .ok_or(ChainError::State("unknown asset_a"))?;
        let b = self
            .assets
            .get(&swap.asset_b)
            .ok_or(ChainError::State("unknown asset_b"))?;
        if swap.amount_a == 0 || swap.amount_b == 0 {
            return Err(ChainError::ZeroSwapAmount);
        }
        if swap.amount_a > a.supply_invariant || swap.amount_b > b.supply_invariant {
            return Err(ChainError::SwapExceedsSupplyInvariant);
        }
        let bytes = postcard::to_allocvec(swap).map_err(|_| ChainError::State("encode error"))?;
        Ok(self.spine.append(Sha256::digest(&bytes).into()))
    }
}
