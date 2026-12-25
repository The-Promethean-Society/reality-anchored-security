# Reality-Anchored Triple-Ratcheting Security

**Version:** 1.0 (Open Architecture Draft)  
**Date:** December 21, 2026  

Domain-agnostic protocol specification for zero-static-key attestation, ephemeral transport encryption, and delay-tolerant networks (LAN / WAN / ELAN).

## Overview
- **3-Body Separation:** Transport / Network (`DAC`), Attestation Gate (`PROM`), and Sovereign Data Store.
- **Triple-Ratchet Key Derivation:** $K_t = \mathrm{KDF}(C_{A,t} \parallel C_{B,t} \parallel R_{\mathrm{MMR},t})$ — zero static keys, zero raw telemetry egress.
- **Contract:** `/depthos/prom/gate` binary state (`LiveAuthenticated` / `NotLiveUnauthenticated`).

See the full PDF specification in this repository.

---

## Full Specification

Reality-Anchored Triple-Ratcheting 
Security: Moving Beyond Static Keys in 
the Post-Quantum Era 
Version: 1.0 (Open Architecture Draft) 
Date: December 21, 2026 
Scope: Domain-agnostic protocol specification for zero-static-key attestation, ephemeral 
transport encryption, and delay-tolerant networks (LAN / WAN / ELAN). 
Abstract 
Conventional security stacks rely on long-lived mathematical secrets—asymmetric public/private 
key pairs and static bearer tokens—that are increasingly vulnerable to harvest-now, decrypt-
later attacks and future cryptographically relevant quantum computers (CRQCs). Even post-
quantum mathematical replacements (lattice- or hash-based KEMs/signatures) still treat identity 
as a static mathematical object decoupled from physical reality. 
This paper introduces a 3-Body, Reality-Anchored Triple-Ratcheting Architecture that 
eliminates long-term static secrets from the primary trust and transport path. Instead of 
anchoring identity in static math alone, nodes continuously derive ephemeral transport ciphers 
from three independent, ever-shifting sources: Node A's live physical entropy, Node B's live 
physical entropy, and an ordered, immutable network commitment spine (Merkle Mountain 
Range / Holographic Chain). Raw physical telemetry never leaves the local enclave; only signed 
commitments and a binary authentication state cross architectural boundaries. 
1. The Crisis with Static-Key & Visual-Token Models 
1. Harvest-Now, Decrypt-Later (HNDL): Recorded classical key exchanges (ECDH/
X25519/RSA) can be stored today and broken retroactively once quantum factoring or 
discrete-log solvers mature. 
2. Replayable Visual Artifacts (QR / Static Codes): QR codes and static pairing tokens 
are photographable, interceptable, and spoofable across rooms or screens—making 
them the weakest link in high-trust systems. 
3. Monolithic Data Exposure: In traditional architectures, the network transport layer, 
authentication gate, and user data store share overlapping contexts, creating large blast 
radii and consent fatigue. 
2. The 3-Body Architectural Separation 
Every node strictly partitions its responsibilities into three isolated planes: 

Plane Name Responsibility Exposure Boundary 
Body 
1 
Transport / 
Network 
(DAC) 
Topology, routing, 
latency-regime 
scheduling, and 
encrypted transit 
frames. 
Sees only encrypted frames 
and the current epoch cipher. 
Never sees raw entropy or 
private data. 
Body 
2 
Attestation 
Gate (PROM) 
Samples local live 
physical entropy, 
verifies co-presence/
liveness, and tracks 
monotonic epochs. 
Emits only a binary state 
(LiveAuthenticated / 
NotLiveUnauthenticated) plus a 
compact < 4 KB commitment 
digest. 
Body 
3 
Sovereign 
Data Store 
Local memory, graphs, 
credentials, and 
application state. 
Completely sealed behind Body 
2. Never hydrates Body 1 
without explicit user consent 
and defined interaction scope. 
 
3. Triple-Ratcheting Key Derivation (No Static Keys) 
Because a quantum computer only accelerates computation and cannot predict live physical 
reality before it occurs, the ephemeral symmetric transit cipher  for epoch  is continuously 𝐾𝑡 𝑡
ratcheted from three independent moving parts: 
Kt = KDF(CA,t || CB,t || RMMR,t) 
 
Where: 
● : Node A's commitment to its local physical entropy window 𝐶𝐴,𝑡 = 𝐻(LiveEntropy𝐴,𝑡 ‖ 𝑡)
(e.g., nanosecond RTT, IMU/clock micro-jitter, thermal/IR/optical state, Hall-lock/clean-
room sensors). 
● : Node B's independent commitment to its own local physical 𝐶𝐵,𝑡 = 𝐻(LiveEntropy𝐵,𝑡 ‖ 𝑡)
entropy window. 

None 
● : The shared, immutable ordered root commitment from the Holographic 𝑅MMR,𝑡
Blockchain / Merkle Mountain Range (MmrSpine). 
Key Security Properties 
 
● Zero Raw Telemetry Egress: Nodes exchange only the compact commitments 𝐶𝐴,𝑡, 𝐶𝐵,𝑡
—never raw sensor streams. 
● Deterministic Symmetry Across Any Latency: Because both Node A and Node B 
prove against the shared commitment spine, both derive  locally without guessing 𝐾𝑡
each other's raw sensor noise. 
● Forward & Post-Compromise Secrecy by Physics: Compromising  yields zero 𝐾𝑡
ability to derive  without simultaneously reproducing two independent live physical 𝐾𝑡+1
environments and the next immutable network root. 
● Symmetric-Only Channel Exposure: The only material exposed in transit is ciphertext 
encrypted under a rapidly expiring epoch key derived from reality and history rather than 
a crackable long-term public key. 
 
4. Bidirectional Access Control & Delay-Tolerant 
Continuation 
● Bilateral Entry Policy: Both the user's node and any target cluster independently 
enforce entry_policy (require_credential, credential_scope, mutual_required). Access 
requires mutual satisfaction. 
● Latency-Agnostic Binary Gate: Across local buses, LANs, WANs, and high-delay links, 
the link metric is strictly binary: connected (true / false) paired with state 
(LiveAuthenticated / NotLiveUnauthenticated). 
● Opt-In Liveness Continuation: By default (liveness_continuation: false), reconnecting 
after a drop requires explicit re-consent. When both sides opt in and the local entropic 
barrier remains unbroken across the disconnect, Body 2 resumes LiveAuthenticated 
automatically. 
● QR Strictly Last-Resort: Static visual pairing is excluded from the primary path and 
reserved solely for zero-radio, zero-NFC, physical-barrier fallback scenarios. 
 
5. Minimal Wire / VFS Contract (/depthos/prom/gate) 
{ 

  "state": "LiveAuthenticated", 
  "connected": true, 
  "epoch": 1797854100, 
  "proof_digest": "<64-char sha256>", 
  "liveness_continuation": false, 
  "entry_policy": { 
    "require_credential": false, 
    "credential_scope": "none", 
    "mutual_required": true 
  } 
} 
 
6. Reference Implementation Notes 
1. Hash Primitive: SHA-256 (or SHA-384 / BLAKE3-256 for additional Grover margin). 
2. Cipher Sleeve: Any fast authenticated symmetric cipher (ChaCha20-Poly1305 or 
AES-256-GCM) keyed directly by . 𝐾𝑡
3. Host Independence: Identical core runs no_std on bare metal (BareMetalSovereign) or 
wrapped over an existing OS (HostedWrapper).
