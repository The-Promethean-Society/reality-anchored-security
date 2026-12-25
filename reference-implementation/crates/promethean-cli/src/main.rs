use promethean_chain::{
    AssetEnvelope, HolographicLedger, MmrSpine, SubClusterCommitment, MAX_MMR_PROOF_BYTES,
};
use promethean_enclave::{mint_test_lease, EnclaveWitness, LocalPresenceSample, SoftwareEnclave};
use promethean_net::{
    select_locale_winners, DailyPulseLedger, MicroShardCommit, MicroShardHeader, NetworkFrame,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn sha2_leaf(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn send_frame(addr: &str, frame: &NetworkFrame) -> std::io::Result<()> {
    let payload = frame
        .encode()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(&(payload.len() as u32).to_le_bytes())?;
    stream.write_all(&payload)
}

fn run_node(bind_addr: &str, peer_addr: Option<&str>, seed: u8) {
    let listener = TcpListener::bind(bind_addr).expect("bind P2P socket");
    listener.set_nonblocking(true).unwrap();
    let state_file = format!("mmr_checkpoint_{}.bin", seed);
    let mut spine: MmrSpine = fs::read(&state_file)
        .ok()
        .and_then(|b| postcard::from_bytes(&b).ok())
        .unwrap_or_default();
    let enclave = SoftwareEnclave::from_seed([seed; 32], [0x99; 32]);
    println!(
        "PROM P2P Node listening on {} (loaded {} MMR leaves, {}B)",
        bind_addr,
        spine.leaf_count,
        spine.serialized_size()
    );

    if let Some(peer) = peer_addr {
        let s = LocalPresenceSample {
            biometric_unlocked: true,
            presence_score_bp: 8800,
            gnss_cell_token: b"cell-01",
            rf_neighborhood_digest: b"rf-01",
        };
        if let Some(lease) = enclave.mint_liveness_lease(&s, [seed.wrapping_add(7); 32], 1, 60) {
            let _ = send_frame(peer, &NetworkFrame::GossipLease(lease));
        }
    }

    for _ in 0..20 {
        if let Ok((mut stream, src)) = listener.accept() {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).is_ok() {
                let len = u32::from_le_bytes(len_buf) as usize;
                let mut buf = vec![0u8; len.min(8192)];
                if stream.read_exact(&mut buf).is_ok() {
                    if let Ok(frame) = NetworkFrame::decode(&buf) {
                        let root = spine.append(sha2_leaf(&buf));
                        let _ = fs::write(&state_file, postcard::to_allocvec(&spine).unwrap());
                        println!(
                            "  [{}] accepted {:?} -> MMR leaves={}, size={}B, root={:02x?}",
                            src,
                            core::mem::discriminant(&frame),
                            spine.leaf_count,
                            spine.serialized_size(),
                            &root[..4]
                        );
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn run_sim() {
    let mut ledger = HolographicLedger::default();
    let mut pulses = DailyPulseLedger::default();
    ledger
        .register_asset(AssetEnvelope {
            asset_id: [1; 32],
            supply_invariant: 1_000_000,
            controller_did: [2; 32],
            compliance_rule_hash: [3; 32],
            atomic_swap_hook: [4; 32],
        })
        .unwrap();
    let mut leases: Vec<_> = (1..=20u8)
        .map(|i| mint_test_lease(i, [0xAA; 32], 1, 10))
        .collect();
    for c in 1..=4u8 {
        let enc = SoftwareEnclave::from_seed([c + 50; 32], [0x99; 32]);
        let s = LocalPresenceSample {
            biometric_unlocked: true,
            presence_score_bp: 8500,
            gnss_cell_token: &[c],
            rf_neighborhood_digest: &[c, c],
        };
        leases.push(enc.mint_liveness_lease(&s, [c + 80; 32], 1, 10).unwrap());
    }
    let winners = select_locale_winners(&leases, 5, &[0x77; 32], 64);
    pulses.record_tick_winners(&winners);
    for (idx, (locale, (did, shard_id))) in winners.iter().enumerate() {
        let hdr = MicroShardHeader::from_keys(*shard_id, &[[idx as u8; 32]], [0x55; 32]).unwrap();
        let wire = NetworkFrame::CommitShard(MicroShardCommit {
            tick: 5,
            header: hdr,
            proposer_did: *did,
            locale_commitment: *locale,
        })
        .encode()
        .unwrap();
        ledger.spine.append(sha2_leaf(&wire));
    }
    ledger
        .commit_subcluster(SubClusterCommitment {
            cluster_id: [0xCC; 32],
            asset_id: [1; 32],
            locked_supply: 250_000,
            sub_mmr_root: [0xDD; 32],
            conservation_proof: [0xEE; 32],
            epoch: 1,
        })
        .unwrap();
    let per_human = ledger.settle_daily_issuance(10_000, &pulses.drain_for_issuance());
    println!(
        "PROM Sim OK | winners={} | daily_prom={} | MMR={}B (<{}KB)",
        winners.len(),
        per_human,
        ledger.spine.serialized_size(),
        MAX_MMR_PROOF_BYTES / 1024
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("node") => run_node(
            args.get(2).map(|s| s.as_str()).unwrap_or("127.0.0.1:9440"),
            args.get(3).map(|s| s.as_str()),
            args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1),
        ),
        _ => run_sim(),
    }
}
