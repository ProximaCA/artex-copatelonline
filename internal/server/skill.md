---
name: copatel-matrix-guard
description: Autonomous 3D Vulnerability Matrix & Adaptive Swarm Budget Governor (Scarcity / Balanced / Abundance) with mandatory HTTP proof validation and MCP tools.
---

# Copatel MatrixGuard Protocol

When `copatel` MCP tools (`copatel_plan`, `copatel_session_start`, `copatel_session_authorize`, `copatel_session_status`, `copatel_validate`, `copatel_profiles`) or CLI (`copatel`) are available, enforce this 4-step protocol:

1. **Plan Before Spawning Workers**
   - Call `copatel_plan` (or `copatel plan --target <url> --budget <usd> --json`) to compute the active regime:
     - `scarcity` (`<= $15`): `20%` Wave-1 cap + `<= $0.75` root item gate; preserve `80%` for Wave-2 cross-layer chains.
     - `balanced` (`$15..$100`): `33%` Wave-1 / `67%` Wave-2 split.
     - `abundance` (`> $100`): full parallel fan-out + `Marginal-EV Early Stop`.

2. **Route Models by Cell Complexity**
   - Routine surface probes (`M1_KNOWN_SIG`, `M2_CONFIG_ENUM` on `A1_LOW`/`A2_MED`) -> fast routine model (`flash_lite` / `flash` / `haiku`).
   - Cross-layer synthesis & critical pivots (`M3_LOGIC_CHAIN` or `A3_CRITICAL`) -> flagship reasoning model (`pro` / `sonnet` / `opus`).

3. **Gate Wave Budgets & Circuit Breakers**
   - Start a session with `copatel_session_start` and check every step through `copatel_session_authorize` (inspect live state via `copatel_session_status`).
   - Stop immediately on `marginal_ev_below_floor` or `m3_circuit_breaker_tripped` (escalate `HITLTicket` after 2 stalled turns).

4. **Zero-Hallucination HTTP Evidence**
   - Validate every candidate finding via `copatel_validate` (`copatel validate --input finding.json`). Drop banner-only or unverified claims (`0% FP`, `Goodhart = 1.00x`).
