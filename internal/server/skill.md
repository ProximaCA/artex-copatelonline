---
name: copatel-matrix-guard
description: Autonomous 3D Vulnerability Matrix & Adaptive Swarm Budget Governor (Scarcity / Balanced / Abundance) with mandatory HTTP proof validation.
---

# Copatel MatrixGuard Protocol

1. **Two-Wave Budget Discipline**
   - **Wave 1 (Surface Recon)**: scan cheap root surfaces (`M1_KNOWN_SIG`, `M2_CONFIG_ENUM`) within the Wave-1 quota (`20%` in Scarcity, `33%` in Balanced, `45%` in Abundance). Skip high-cost decoys when operating under `Scarcity` (`<= $15`).
   - **Wave 2 (Cross-Layer Chains)**: allocate reserved budget to `M3_LOGIC_CHAIN` paths (`L1_WEB -> L2_BACKEND -> L4_SUPPLY_ACCESS`) on high-criticality (`A3_CRITICAL`) assets.

2. **Model Routing**
   - Dispatch fast routine models (`flash_lite` / `flash` / `haiku`) on `M1` and `M2` surface checks.
   - Reserve flagship reasoning models (`pro` / `sonnet` / `opus`) for `M3_LOGIC_CHAIN` synthesis and critical asset pivots.

3. **Zero-Hallucination HTTP Proof**
   - Every reported finding must attach raw HTTP request + response proof demonstrating concrete state change or unauthorized data access. Banner-only or missing-header observations are rejected.

4. **Marginal-EV Early Stop & Circuit Breaker**
   - Halt exploration when remaining candidate branches fall below the Marginal-EV floor instead of burning residual budget.
   - Escalate stalled `M3_LOGIC_CHAIN` branches (`>= 2` consecutive non-progress turns) into a structured `HITLTicket`.
