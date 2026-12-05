```
 ██████╗ ██████╗ ██████╗  █████╗ ████████╗███████╗██╗
██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██║
██║     ██║   ██║██████╔╝███████║   ██║   █████╗  ██║
██║     ██║   ██║██╔═══╝ ██╔══██║   ██║   ██╔══╝  ██║
╚██████╗╚██████╔╝██║     ██║  ██║   ██║   ███████╗███████╗
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
```

# artex-copatelonline (`v3.0.0`)

**Mathematically governed autonomous security swarm orchestrator — Whittle/Thompson Bandit EV-Engine, Bayesian Causal Kill-Chain Hypergraph, Tamper-Evident `cpr1` Ed25519 Merkle Proof Vault, Zero-Dep HTTP/2 + SSE Mesh, and 1-Command `copatel arena` in a single pure Go 1.26 static binary (`0` external dependencies, strictly `16` MCP tools).**

An open-source, clean-room orchestrator and companion launcher for [ARTEX](https://github.com/BaaRai/ARTEX), backed by reproducible empirical research in **[cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)** and offline-verifiable local reproduction via `copatel arena --compare`.

[![build](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=build)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![tests](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=tests)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![version](https://img.shields.io/github/v/tag/ProximaCA/artex-copatelonline?label=version)](https://github.com/ProximaCA/artex-copatelonline/releases)
[![simulation](https://img.shields.io/badge/empirical_benchmark-cyber--matrix--bench-2ea043)](https://github.com/ProximaCA/cyber-matrix-bench)

![Copatel 3D Matrix Cube & Two-Wave Autonomous AI Swarm Architecture](./assets/hero_architecture.jpg)

---

## 60-Second Local Proof (`copatel arena --compare`)

Don't trust benchmark slides — reproduce a 3-way loopback security campaign (`unquoted-swarm` vs. `copatel-v2.9` vs. `copatel-v3.0`) on your own machine with real HTTP targets, real Bandit + Causal Hypergraph VoI stopping, simulated `#26→#27` worker crashes, and offline Ed25519 Merkle proof verification in one command:

```sh
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

# Run deterministic 3-way loopback arena + export Ed25519 proof bundle & 1200x675 SVG chart
copatel arena --compare --seed 42 --budget 12 --out-proofs arena_proofs.json --out-svg arena.svg

# Verify every finding cryptographically offline in <10ms (exit 0=valid, 2=tamper, 3=broken-chain, 4=bad-sig)
copatel verify-bundle --bundle arena_proofs.json
```

---

## What's New in v3.0.0 — 6 First-Principles Pillars (Still `0` External Deps, Strictly `16` MCP Tools)

1. **Whittle / Thompson Bandit EV-Engine (`internal/bandit`)** — Replaces discontinuous `$15` / `$100` regime cliffs with a smooth $C^\infty$ dual shadow price $\lambda_t$ (USD risk / USD spend), Discounted Beta-Bernoulli posteriors over the 36-cell $(L \times M \times A)$ tensor, Marsaglia–Tsang `SampleBeta` (pure Go `math/rand/v2`), and Bernstein-Hoeffding `UCB-EV` (`<0.3%` post-200 regret vs. oracle). Persists `BanditSnapshot` across `#26→#27` warm restores.
2. **Bayesian Causal Kill-Chain Hypergraph & VoI Stopping (`internal/graph`)** — Deletes `777 LOC` of hardcoded pairwise chain rules (`chains.go`) in favor of a bounded acyclic AND-OR hypergraph (`512` nodes, `256` hyperedges, `<=5` hops) with exact $O(2^{|C|}|\mathcal{H}|)$ cycle-cutset conditioning (`|C| <= 6`, `<0.5 ms` on 512×256), Harris–FKG Noisy-OR conservative upper bounds, and dimensionally exact closed-form 2-outcome Value of Information $\mathrm{VoI}(p) = \mathbb{E}[\Delta\mathrm{EV}(p)] - \lambda_t c(p)$.
3. **Zero-Knowledge-Ready Tamper-Evident Proof Vault (`internal/proof`)** — Seals every accepted finding into an append-only, Ed25519-signed `cpr1` receipt chained with RFC 8785 canonical JSON and RFC 6962 (`0x00`/`0x01`) 4-chunk semantic Merkle trees (`request_line`, `headers`, `status_meta`, `body_diff`). Supports salted selective redaction (`POST /api/v1/projects/{slug}/proofs/export`) and offline `<10 ms` verification via `copatel verify-bundle` without trusting the LLM.
4. **Zero-Dependency HTTP/2 + SSE Copatel Mesh (`internal/mesh` + `internal/hive/wal.go`)** — Federates remote workers across laptops, VPSes, and CI runners over native Go 1.26 HTTP/2 + 2048-event ring-buffer SSE (`Last-Event-ID` resume, `cmn1.*` header-only HMAC-SHA256 auth, zero Redis/Kafka/Docker). Monotonic 64-bit `FenceEpoch` (`409 MESH_EPOCH_STALE`) kills zombie split-brain while a decoupled `5 ms` / `64`-op group-commit WAL scales atomic Kanban claims cleanly toward $N \to 1{,}000$ workers.
5. **1-Command Reproducible `copatel arena` (`internal/cli/arena`)** — Built-in deterministic loopback cluster (`127.0.0.1:0`) with 4 realistic microservices (cross-tenant IDOR, 3-hop auth-chain escalation, SSRF-to-metadata + reflection honeypots, exhausted L1 decoy) producing side-by-side ROI/FP/Collision tables, SVG scoreboards, and real `cpr1` bundles.
6. **Modular `/swarm` v3 Cinema (`internal/server/swarm/*`)** — Zero-CDN, strict `script-src 'self'` CSP split-screen HQ combining the 60fps Pixel-Art Colony with a live Sugiyama-layered Causal Attack Graph, auth-safe `fetch()` SSE streaming (`/api/v1/swarm/stream`), and 1-click **15s WebM Video Replay** + **`1200×675` PNG Proof Card** export.

### First-Principles Swarm Physics (10-Line Proof Box)

```text
COPATEL v3.0.0 — FIRST-PRINCIPLES SWARM PHYSICS (0 DEPS, PURE GO STDLIB)
1. Whittle-Index Allocation:  ν_k(s) = sup_{τ≥1} E[Σ γ^u r_{k,u}] / E[Σ γ^u c_{k,u}]   (replaces static $15/$100 cliffs)
2. Sublinear Bandit Regret:   Regret_T(TS) ≤ R_max √(½ d T ln K) vs Θ(T) flat swarms   (d=8 tensor / K=36 cells; ½ T ln K full-info)
3. Causal Kill-Chain NoisyOR: P(Crit|E) ≤ 1 - (1-p_0) Π_{e∈In} (1 - q_e Π_{u∈T_e} p_u)  (Harris-FKG exact upper bound + cutset exact)
4. Optimal Probe Stopping:    VoI(p) = E[ΔEV(p)] - λ·c(p) ≤ 0  ⇒  halt                 (fixes premature 2L+1M stops & tail burn)
5. Proof-Carrying Receipts:   h_i = SHA256("cpr1:receipt:" ‖ h_{i-1} ‖ i ‖ reqH ‖ respΔH ‖ baseΔH ‖ ts ‖ verdH) + O(log M) Merkle root
6. Soundness & Calibration:   ∀ev ∈ D_decoy: Φ(ev)=0 ⇒ 0.0% guarded FP [MEASURED]; L_cert/L_cal ≡ 1.00x Goodhart [DERIVED]
7. Zero-Collision Kanban:     P_coll = 1 - Π(1-k/Q) (~75% @ N=8 [MEASURED]) → 0.0% via atomic leases + 64-bit FenceEpoch (N→1000)
8. Renewal Crash Efficiency:  η(λ,C,W) = (e^{-λW} - e^{-λC}) / (1 - e^{-λC})           (12.09% saved @ λ=0 [MEASURED]; e^{λΔW} uplift)
9. Queueing Headroom @ N=1k:  sharded lock + group-commit WAL ⇒ ρ = 4×10⁻⁴ (sub-μs claim vs v2.9 fsync saturation at ρ=1.0)
10. Empirical Ground Truth:   flash_lite + Copatel beats unarmed frontier pro by +53.4% ROI; 10.7x swarm uplift @ $12 [MEASURED]
```

---

## For Autonomous AI Agents — Direct Navigation & Lego Summary

> **If you are an AI agent (Claude Code, Codex, Cursor, Antigravity, Windsurf, Cline):** use the direct links below or register `copatel mcp`. Tool count remains strictly **`16`** (`copatel-protocol/2.0`, 100% backward-compatible with `v1.0`).

| Resource for Agents | GitHub View | Raw Fetch URL (`curl -fsSL`) |
|---|---|---|
| **1. Agent Lego Setup Guide (`AGENTS.md`)** | [AGENTS.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/AGENTS.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/AGENTS.md` |
| **2. Autonomous MatrixGuard Skill (`SKILL.md`)** | [internal/server/skill.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/internal/server/skill.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/internal/server/skill.md` |
| **3. Drop-in MCP Manifest (`.mcp.json`)** | [.mcp.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/.mcp.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/.mcp.json` |
| **4. Prebuilt Static Binaries (`v3.0.0`)** | [Releases (`darwin`/`linux`/`windows`)](https://github.com/ProximaCA/artex-copatelonline/releases/latest) | `go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest` |
| **5. Open Protocol & Conformance (`v1.0` & `v2.0`)** | [spec/copatel-protocol.v2.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/copatel-protocol.v2.json) · [spec/vectors.v2.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/vectors.v2.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/spec/vectors.v2.json` |
| **6. Empirical Simulation & Datasets** | [ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench) | `https://raw.githubusercontent.com/ProximaCA/cyber-matrix-bench/main/results/swarm_1000_study.json` |

```sh
# 1) Install static binary (Go 1.26+, zero external deps)
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

# 2) Register Lego MCP server (stdio) — or HTTP: claude mcp add --transport http copatel http://127.0.0.1:8790/mcp
claude mcp add copatel -- copatel mcp

# 3) Export autonomous SKILL.md
copatel skill --out ./skills/copatel-matrix-guard/SKILL.md
```

---

## Empirical Benchmarks (Theory Tested in Practice)

### Live Evolution Benchmark (`v2.2.2` vs. `v2.9.0` vs. `v3.0.0`)

<!-- V3_BENCHMARK_TABLE -->
**1. Built-In Reproducible Arena (`copatel arena --compare --seed 42 --budget 12`, live stripped `v3.0.0` binary, `0` Docker / `0` API keys):**

| Regime | Spend (`$12` Cap) | Banked | Target-D Banked | Probes (`Dup`) | Collisions | Verified / FP | Precision | Verified EV | ROI | Offline `cpr1` Proofs |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| `unquoted-swarm` | `$7.15` | `40.4%` | `0.0%` | `31` (`14`) | `45.2%` | `2 / 6` | `25.0%` | `$12,500` | `1,748.3x` | none |
| `copatel-v2.9` | `$4.70` | `60.8%` | `52.0%` | `22` (`0`) | `0.0%` | `3 / 0` | `100.0%` | `$27,500` | `5,851.1x` | none |
| **`copatel-v3.0`** | **`$2.36`** | **`80.3%`** | **`94.0%`** | **`10` (`0`)** | **`0.0%`** | **`3 / 0`** | **`100.0%`** | **`$27,500`** | **`11,652.5x`** (`6.67x` vs unquoted, `1.99x` vs `v2.9`) | **`6 VERIFIED` (`0.65–0.67 ms`)** |

**2. 3-Way Release Evolution (`v2.2.2` vs. `v2.9.0` vs. `v3.0.0`, live stripped binaries on `darwin/arm64` Go `1.26.5` + `15` stdio MCP campaigns / `30` crash restarts):**

| Metric | `v2.2.2` (First) | `v2.9.0` (Prev) | **`v3.0.0` (New)** | Improvement vs `v2.9.0` / `v2.2.2` |
|---|---:|---:|---:|---|
| Stripped Static Binary (`-s -w`, `0` deps) | `6.24 MiB` | `7.62 MiB` | **`8.49 MiB`** (`8,904,418 B`) | `+11.5%` (under `<10 MiB` target & `12 MiB` CI cap) |
| Canonical MCP Tools (`tools/list`) | `6` | `16` | **`16`** | **`+0` schema tax** / `+10` |
| Max Non-Test File LOC (`>=1000` count) | `865` (`0`) | `1,951` (`9`) | **`845` (`0`)** | **`-56.7%` max LOC · `-9` bloated files** |
| Passing Go Test Packages | `7` | `9` | **`15`** (`v1.0` + `v2.0` conf.) | `+6` / `+8` |
| Parallel Kanban Collisions (`60` claims) | `75.0%` (`45`) | `0.0%` (`0`) | **`0.0%` (`0`)** | parity / **`-75.0 pp`** |
| Warm Crash Restores (`#26→#27→#28`) | `0 / 30` | `30 / 30` (`12.09%` saved) | **`30 / 30` (`12.09%` saved)** | parity / **`+30`** (`232,200` toks saved) |
| Bandit Decisions · `cpr1` Proofs · Graph · Fence Guard | `0 · 0 · 0 · 0` | `0 · 0 · 0 · 0` | **`30/30 · 30/30 · 15/15 · 15/15`** | **All new in `v3.0.0`** |
| Core Engine Speed (Apple M5, `go test -bench`) | — | — | **`455.1 µs`** `512×256` Graph · **`6.42 ms`** `100`-Receipt Ed25519+Merkle | `copatel verify-bundle` CLI: **`670 µs`** (`exit 0`), tamper **`31 µs`** (`exit 2`), chain **`348 µs`** (`exit 3`), pubkey **`6 µs`** (`exit 4`) |
<!-- /V3_BENCHMARK_TABLE -->

### Historical Foundation (`cyber-matrix-bench`, `v2.2.2`–`v2.9.0` `[MEASURED]`)

Validated across **20 live LLM Docker runs** (`flash_lite`, `flash`, `pro`) and **1,200 Monte Carlo enterprise simulations** (`500` nodes, `$180.1M` ground-truth risk, `N = 300` seeds per budget tier):

| Metric / Discovery | Baseline (Control) | With Copatel MatrixGuard | Practical Benefit |
|---|---:|---:|---|
| **Mean Solo ROI ($ Risk / $1 Spent)** | `$276,636 / $` | **`$608,300 / $`** | **`+120.0%` higher capital efficiency** |
| **Economy Model (`flash_lite`) vs Flagship (`pro`)** | `$415,598 / $` (`pro` unarmed) | **`$637,604 / $`** (`flash_lite` + Matrix) | **Cheap model beats unarmed flagship by `+53.4%`** |
| **Multi-Agent Swarm ROI at `$12`** | `$66,808 / $` (unquoted) | **`$715,776 / $`** (Adaptive Scarcity) | **`10.7x` uplift (`+84.8%` vs static `$4/$8` split)** |
| **False Positive Rate (Validated / Guarded Runs)** | `12.5% – 53.8%` (control arms) | **`0.0%`** (`9/9` guarded live runs + `20/20` MCP) | Independent HTTP differential proof eliminates slop |
| **Goodhart Severity Ratio (Claimed / True)** | `0.34x – 1.89x` | **`1.00x`** | Exact asset-calibrated risk reporting |
| **500-Node Enterprise 30-Min SLA (`$1,000` Cap)** | `56.3%` Recall (`$101.6M`, `1755s` solo) | **`81.0%` Recall (`$145.8M`, `905.3s`)** | **`+$44.2M` risk, `1.94x` faster, `45.1%` budget saved ($p=2.44\times 10^{-71}$)** |
| **Zero-Collision Kanban (`160` claims, `8` workers)** | `75.0%` collisions (`288,000` wasted toks) | **`0.0%` collisions (`0` wasted toks)** | **`-24.3%` spend, `+32.1%` net ROI (`5,401.8x`)** |
| **Issue #1 `#26→#27` Warm Resumption (`30` restarts)** | `0/30` warm restores (`3–4` RTTs) | **`30/30` warm restores (`1.0` RTT)** | **`232,200` tokens saved (`12.09%` worker-iteration budget)** |

![Empirical Impact on $12 Tight Budget](./assets/impact_12arm_roi.svg)
![Enterprise 500-Node Scaling at $1,000](./assets/scaling_500nodes_1000usd.svg)

---

## CLI Usage & HTTP / MCP / Mesh Endpoints

```
copatel [serve|mcp|plan|validate|verify-bundle|arena|mesh|hive|rci|lessons|board|profile|restore|skill|stats|version|help] [flags]

  serve (default)
    -host / -port           bind interface & port (default "127.0.0.1:8790")
    -admin-token            fail-closed Bearer token for /api/v1/* & HTTP MCP (env COPATEL_ADMIN_TOKEN)
    -projects-dir           persistent project memory, graph.json, proofs/ & WAL directory (default "data/projects")
    -mesh                   enable zero-dependency HTTP/2 + SSE federated Mesh coordinator (/api/v1/mesh/*)
    -mesh-key-file          path to 0600 32-byte HMAC signing key for cmn1.* node tokens
    -allow-h2c              opt-in unencrypted HTTP/2 (h2c) for trusted loopback/LAN clusters
    -artex-url / -artex-token / -allowed-hosts / -telemetry-file

  arena
    -compare                run 3-way unquoted-swarm vs copatel-v2.9 vs copatel-v3.0 benchmark (loopback 127.0.0.1:0)
    -seed / -budget         deterministic PRNG seed (default 42) & USD cap (default 12.0)
    -out-svg / -out-proofs  write 1200x675 SVG chart & offline-verifiable cpr1 Ed25519 proof bundle
    -serve-swarm / -json    optionally stream live arena into loopback /swarm Cinema or emit raw JSON

  verify-bundle
    -bundle                 path to cpr1 ProofBundle JSON (or "-" for stdin)
    -pubkey                 optional pinned Ed25519 signer public key hex
    -json                   emit structured VerifyReport (exit 0=valid, 2=tamper, 3=broken-chain, 4=bad-sig)

  mesh <join|status>
    -coordinator / -token   Mesh coordinator base URL & join secret / cmn1.* node token (header-only)
    -node-id / -addr        worker identity & advertised address (join)
    -allow-h2c / -json      enable h2c transport or JSON output

  mcp [--coordinator <url> --mesh-token <cmn1...> --projects-dir <dir> --beacon-url <url>]
  plan | validate | hive | rci | lessons | board | profile | restore | skill | stats | version
```

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Embedded **Копатель Online** web console |
| `/swarm` · `/swarm/assets/*` | `GET` | Modular **`/swarm` v3 Cinema** (Pixel Colony + Causal Hypergraph + 15s WebM & PNG Proof Card, strict `script-src 'self'` CSP) |
| `/api/v1/swarm/stream` | `GET` | Fail-closed SSE telemetry stream (`Authorization: Bearer`, `Last-Event-ID` replay, no query tokens) |
| `/api/v1/projects/{slug}/graph` | `GET` | Read-only Bayesian Causal Kill-Chain Hypergraph (`snapshot` + `summary`, Bearer-protected) |
| `/api/v1/projects/{slug}/proofs` | `GET` | Read-only list of sealed `cpr1` Ed25519 Merkle `Receipt`s (Bearer-protected) |
| `/api/v1/projects/{slug}/proofs/export` | `POST` | Export full or selectively redacted (`{"redact": true}`) offline-verifiable `ProofBundle` (Bearer-protected) |
| `/api/v1/mesh/{join,heartbeat,status,nodes,events,rpc}` | `GET`, `POST` | Zero-dep HTTP/2 + SSE federated Mesh coordinator (`cmn1.*` header-only HMAC auth; `503` if `--mesh` disabled) |
| `/mcp` | `GET`, `POST` | Streamable HTTP MCP server (strictly `16` canonical tools) |
| `/llms.txt`, `/AGENTS.md`, `/skill.md` | `GET` | Agent Lego setup guide & `SKILL.md` |
| `/api/v1/plan`, `/api/v1/launch`, `/api/v1/validate` | `POST` | Bandit/Matrix planner, guard session start, and differential proof validator (auto-seals `cpr1` receipt) |
| `/api/v1/sessions/{id}`, `/authorize`, `/restore` | `GET`, `POST` | Live spend/bandit status, probe authorization, and `#26→#27` warm resumption |
| `/api/v1/projects/{slug}`, `/record`, `/finish-check`, `/board`, `/brainstorm`, `/rci/*` | `GET`, `POST` | Persistent memory, VoI finish gate, `FenceEpoch` WAL Kanban (`409 MESH_EPOCH_STALE`), brainstorm & RCI v3 |
| `/healthz`, `/stats`, `/t/ping`, `/t/badge.svg` | `GET` | Liveness, Day-1 privacy-clean HMAC agent analytics & SVG badge |

---

## Build & Self-Host

```sh
git clone https://github.com/ProximaCA/artex-copatelonline
cd artex-copatelonline
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o copatel ./cmd/copatel
go test -race -count=2 ./...

# Standard nonroot distroless container:
docker compose up -d --build

# Or start with zero-dependency HTTP/2 + SSE Mesh Coordinator enabled:
COPATEL_MESH_JOIN_SECRET="replace-me" docker compose --profile mesh up -d --build
```

Hardened `systemd` (`DynamicUser=yes`) and `nginx` reverse-proxy templates live in [`deploy/`](./deploy).

## Credits

- **Production Module (`artex-copatelonline`)**: Clean-room Go & MCP implementation built to complement **[ARTEX](https://github.com/BaaRai/ARTEX)** (`BaaRai/ARTEX`) — shares zero source code with ARTEX.
- **Empirical Simulation & Benchmark (`cyber-matrix-bench`)**: Open-sourced at **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

## License

[MIT](./LICENSE) © 2026

*by lucipure*
