# Reality-Anchored Triple-Ratcheting Security

Domain-agnostic protocol specification for zero-static-key attestation, spacetime-anchored physical entropy fusion, optical particle-cloud pairing, ephemeral transport encryption, and delay-tolerant networks (LAN / WAN / ELAN).

## Core Concepts

* **3-Body Separation:** Strictly isolates Transport / Network (`DAC`), Attestation Gate (`PROM`), and Sovereign Data Store so raw physical telemetry and private data never cross boundaries.
* **Triple-Ratchet Key Derivation:** Continuously derives ephemeral symmetric transit ciphers from three moving commitments—Node A's live entropy ($C_{A,t}$), Node B's live entropy ($C_{B,t}$), and the shared immutable Merkle Mountain Range root ($R_{\mathrm{MMR},t}$): $K_t = \mathrm{KDF}(C_{A,t} \parallel C_{B,t} \parallel R_{\mathrm{MMR},t})$.
* **Spacetime-Anchored Entropy Fusion:** Fuses low-dimensional physical sensor projections (optical/IR, thermal, IMU, RTT) into a high-dimensional joint liveness state at epoch $t$.
* **Live-Entropy Optical Particle Cloud:** Replaces static, replayable QR codes with a live-entropy-driven optical pairing field (with full headless parity for non-visual nodes).
* **Binary Gate Contract:** Exposes `/depthos/prom/gate` (`LiveAuthenticated` / `NotLiveUnauthenticated`) with mutual `entry_policy` enforcement.

## Specification Versions

| Version | Date | Status | Document |
| --- | --- | --- | --- |
| **v1.2** | Dec 24, 2026 | **Latest** | [Read v1.2](v1.2.md) |
| **v1.1** | Dec 22, 2026 | Superseded | [Read v1.1](v1.1.md) |
| **v1.0** | Dec 21, 2026 | Initial | [Read v1.0](v1.0.md) · [PDF](Reality-Anchored%20Triple-Ratcheting%20Security_%20Moving%20Beyond%20Static%20Keys%20in%20the%20Post-Quantum%20Era%20(1).pdf) |

## Reference Implementation

A standalone, runnable Rust Cargo workspace lives in [`reference-implementation/`](reference-implementation/) (`cargo test --workspace`).
