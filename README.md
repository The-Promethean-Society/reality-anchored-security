# Reality-Anchored Triple-Ratcheting Security

**Version:** 1.0 (Open Architecture Draft)  
**Date:** December 21, 2026  

Domain-agnostic protocol specification for zero-static-key attestation, ephemeral transport encryption, and delay-tolerant networks (LAN / WAN / ELAN).

## Overview
- **3-Body Separation:** Transport / Network (`DAC`), Attestation Gate (`PROM`), and Sovereign Data Store.
- **Triple-Ratchet Key Derivation:** $K_t = \mathrm{KDF}(C_{A,t} \parallel C_{B,t} \parallel R_{\mathrm{MMR},t})$ — zero static keys, zero raw telemetry egress.
- **Contract:** `/depthos/prom/gate` binary state (`LiveAuthenticated` / `NotLiveUnauthenticated`).

See the full PDF specification in this repository.
