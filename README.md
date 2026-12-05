```
 ██████╗ ██████╗ ██████╗  █████╗ ████████╗███████╗██╗
██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██║
██║     ██║   ██║██████╔╝███████║   ██║   █████╗  ██║
██║     ██║   ██║██╔═══╝ ██╔══██║   ██║   ██╔══╝  ██║
╚██████╗╚██████╔╝██║     ██║  ██║   ██║   ███████╗███████╗
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
```

# artex-copatelonline (`v3.2.0`)

**Mathematically governed autonomous security swarm orchestrator — Empirical-Bayes Bandit EV-Engine, Smith–Kadane Causal Kill-Chain Hypergraph, Wire-Attested Ed25519 Merkle Proof Vault, Task-Body Session Resumption, Per-Role Model Config & Provider `$/hour` Stop-Cock, Zero-Dep HTTP/2 + SSE + CRDT Mesh, and Flight-Recorder `/swarm` v3.1 Cinema in a single pure Go 1.26 static binary (`0` external dependencies, strictly `16` MCP tools).**

An open-source, clean-room orchestrator and companion launcher for [ARTEX](https://github.com/BaaRai/ARTEX), backed by reproducible empirical research in **[cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)** and offline-verifiable local reproduction via `copatel arena --compare`.

[![build](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=build)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![tests](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=tests)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![version](https://img.shields.io/github/v/tag/ProximaCA/artex-copatelonline?label=version)](https://github.com/ProximaCA/artex-copatelonline/releases)
[![simulation](https://img.shields.io/badge/empirical_benchmark-cyber--matrix--bench-2ea043)](https://github.com/ProximaCA/cyber-matrix-bench)

![Copatel 3D Matrix Cube & Two-Wave Autonomous AI Swarm Architecture](./assets/hero_architecture.jpg)

---

## 60-Second Local Proof (`copatel arena --compare`)

Reproduce a seeded 3-way deterministic loopback harness check (`unquoted-swarm` vs. `copatel-v2.9` vs. `copatel-v3.1`) on your own machine — including tight `$6` budget Smith–Kadane 3-hop chain recovery, Ed25519 Merkle proof sealing, offline verification, and white-label SARIF 2.1.0 export — with zero Docker and zero API keys:

```sh
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest

# 1) Preflight check + print absolute-path MCP config for Claude Code / Cursor / Codex / Antigravity
copatel doctor
copatel init --client claude

# 2) Run deterministic 3-way loopback arena + export cpr1/cpr2 proof bundle & 1200x675 SVG chart
copatel arena --compare --seed 42 --budget 6 --out-proofs arena_proofs.json --out-svg arena.svg

# 3) Verify cryptographically offline (<2 ms) & export SARIF 2.1.0 / HackerOne / GHSA reports
copatel verify-bundle --bundle arena_proofs.json
copatel export-report --bundle arena_proofs.json --format sarif --out arena.sarif.json

# 4) Or launch live hydrated /swarm v3.1 Cinema directly from an arena run
copatel arena --compare --seed 42 --serve-swarm --open
```

---

## What's New in v3.2.0 — Zero-Code Sidecar, CI Fix-Verification Gate & Scoped Delta Context

1. **Zero-Code Proxy-Sidecar (`copatel run -- <any-agent-or-scanner>`):**
   - Wraps **any** autonomous agent or tool (ARTEX, Claude Code, Codex, nuclei, custom scripts) with `HTTP_PROXY`/`HTTPS_PROXY` + ephemeral `0600` MITM CA PEM (`COPATEL_PROXY_CA_FILE`) in one command — zero prompt or MCP changes required.
   - **Proxy-Level Swarm Dedup (`--dedup`):** Caches safe idempotent `GET`/`HEAD` responses keyed by full sorted non-hop request headers (multi-value Cookie/Origin/Auth isolation, never caches `Set-Cookie`/`Vary: *`/`private`/`>256 KiB`), serving repeat swarm hits directly with `X-Swarm-Dedup: hit` without touching upstream.
   - **Background Auto-Witness Sealing (`--auto-proof-project` / `--out-bundle` / `--out-sarif`):** Automatically pairs same-caller version-sibling `403→200` (`authz`) and cross-tenant distinct-principal `200→200` (`bola`) wire captures into Ed25519 `cpr2` receipts and white-label SARIF 2.1.0 reports.
2. **Deterministic Replay & CI PR Gate (`copatel replay --expect-fixed` & `copatel export-repro`):**
   - Verifies the `cpr1`/`cpr2` bundle cryptographically offline first (fail-closed), then replays accepted findings against live staging/PR URLs (`--target https://pr-42.staging.app --expect-fixed`) through an SSRF-hardened dialer (`netip` full reserved/CGNAT/NAT64 blocking). Exits `0` only if every finding is `FIXED`; fails closed (`exit 1`) on `STILL_VULNERABLE`, `5xx`/`429`/`3xx`, or empty bundles.
   - `copatel export-repro --format curl|pytest|go-test` turns verified unredacted proof bundles into runnable white-label shell/Python/Go regression tests with strict shell/AST quoting.
3. **Scoped Delta MCP Context & `verify-bundle` Accuracy:**
   - `copatel_project_context` & `copatel_session_restore` add `scope` (service/path prefix filter), `max_leads` (default `15` pending leads with truncation counters), and content-hashed `since_seq` (`unchanged: true` fast-path), slashing large-cluster context size by `>90%`.
   - `verify-bundle --require-wire-attested` enforces wire attestation on every `accepted == true` receipt while tolerating non-wire rejected diagnostic receipts in mixed bundles (and failing closed when `0` wire-attested receipts exist).

## What's New in v3.1.1 (Scale & Swarm Optimizations, Still `0` External Deps, Strictly `16` MCP Tools)

- **Large-Scale MCP Context Diet:** `copatel_project_context` and `copatel_session_restore` filter resolved leads/chains by default (`include_resolved: true` restores full history); `copatel_swarm_board` mutations return `task` + compact stats + last `5` messages (`include_board: true` returns full `board.tasks`); `copatel proxy --max-captures` (up to `8192`) prevents LRU capture eviction across 100+ concurrent workers.
- **Strict Role Claims & Finish-Gate Accuracy:** `copatel_swarm_board(action="claim", strict_role=true)` enforces exact-role claims (failing closed on invalid/empty role) with explicit `claim_status` (`"claimed"` | `"no_claimable_tasks"`) and zero spurious checkpoint writes on empty polls; `copatel_finish_check` blocks premature stop on active Kanban tasks while ignoring stale tasks whose linked lead/chain is already resolved.
- **Wire-Attested Second Control & Telemetry Precision:** `second_control_capture_id` (plus Mesh coordinator forwarding and strict anti-replay/anti-inline enforcement) seals dynamic-JSON 200-vs-200 BOLA proofs directly from `copatel proxy`; 200-vs-200 BOLA without `baseline.principal_id` returns an actionable diagnostic; explicit `project_slug` proof verdicts eliminate `memory.telemetry.proof_accepted` / `leads_verified` drift.

## What's New in v3.1.0 (Still `0` External Deps, Strictly `16` MCP Tools)

1. **Math Core Hardening (`internal/bandit`, `internal/graph`, `internal/planner`, `internal/rci`)**:
   - **Empirical-Bayes Hierarchical Log-Odds Partial Pooling (`M1`)** + **Two-Sided Bernoulli CUSUM-LLR Changepoint Soft-Reset (`M4`)** for `~4×` faster WAF/hotfix adaptation.
   - **Smith–Kadane $O(k \log k)$ Multi-Step Conjunctive Lookahead VoI (`M2`)** + **Tarjan Biconnected Cutset Pruning** (`512×256` hypergraph propagation cut **`17.4×`**, down to **`26.1 µs/op` / `16 allocs`**), eliminating premature halts on `$15k` 3-hop chains under tight `$3–$6` budgets.
   - **Idempotent KL-Trust-Region Anchored RCI Priors (`M5`)** + unbiased Wave-1 share & smooth $C^\infty$ budget scaling (`M7`) + auto-volatile two-sample JSON diff (`0.0%` FP preserved).
2. **End-to-End Wire-Attested Intercept Proxy (`copatel proxy`) & Proof Vault v2 (`internal/proof`, `internal/cli/proxy`, `internal/validator`)**:
   - Pure-Go loopback HTTP/HTTPS intercept proxy (`--allow-hosts`, SSRF dialer guard, RPS limiter, `$/hr` stop-cock) hashing authentic upstream HTTP wire bytes + `tls_peer_cert_sha256` into `WireWitness` (`capture_source: "proxy_wire"`) receipts, wired end-to-end via `capture_id` + `baseline_capture_id` across MCP `copatel_validate`, HTTP `POST /api/v1/validate`, and CLI `copatel validate` (with `COPATEL_PROXY_URL` pinning, loopback `Dialer.Control`, SHA-256 capture integrity verification, and white-label SARIF/H1/GHSA report export).
   - **Explicit Trust-Boundary Distinction:** A local `copatel proxy` (`capture_source: "proxy_wire"`) cryptographically defeats **LLM prompt-injection & hallucinated evidence** (the model cannot fabricate upstream HTTP responses). Against an **adversarial host/prover**, add independent external coordinator witness co-signatures (`POST /api/v1/mesh/witness` verified via `--min-witnesses` & `--trusted-witnesses`).
   - Replaced $O(N^2)$ vault rewrite with $O(1)$ `O_APPEND` + truncate-rollback (`1,000`-receipt append heap cut **`229×`**: `6,552 MB → 28.6 MB`; `31.4 MB` in Go bench), parallelized Ed25519 verification (**`1.18 ms`** for 100 receipts / **`12.04 ms`** for 1,000 receipts, **`4.6–5.5×` faster**), added compact `~4 KB` single-finding RFC 6962 `FindingProof` excerpts, and added white-label `copatel export-report --format sarif|h1|ghsa`.
3. **Operator Control Plane — Task-Body Resume, Atomic Lease Takeover, Per-Role Models & Provider `$/hour` Stop-Cock**:
   - **Task-Body Session Resumption & Crash Takeover:** `copatel_swarm_board(action="checkpoint"|"reclaim"|"resume")` persists structured `resume_body` (`facts`, `leads`, `dead_ends`, `scratchpad`, `last_step`, `timeout_count`) directly on Kanban tasks. A replacement worker calling `copatel_session_restore(exploration_id, restore_token, task_id, agent_id)` atomically takes over unexpired crashed leases with `fence_epoch++` and zero cold re-discovery.
   - **Per-Role Model Config (Zero SQL):** Manage `scout`, `forager`, `alchemist`, `critic`, `wave1`, `wave2`, `default` models via `/swarm` UI or `GET/PUT /api/v1/swarm/config` (atomic `0600` JSON, auto-applied on `/api/v1/plan`, `/api/v1/launch`, ARTEX dispatch, and MCP).
   - **Global Provider `$/hour` Stop-Cock:** Rolling 60-minute USD/hour spend caps (`COPATEL_PROVIDER_HOURLY_CAPS` or `/swarm` UI gauges) + instant 1-click **Emergency Stop** enforced fail-closed across MCP, HTTP (`429 Retry-After` / `503 EMERGENCY_STOP_ACTIVE`), and `copatel proxy`.
4. **Live-LLM Friction Fixes, MCP Schema Diet & Coalesced Delta WAL**:
   - Serialized `tools/list` cut from `26,369 B` to **`14,133 B`** (strictly `16` tools), `copatel_session_status` trimmed by `-93.5%` (`29,998 B → 1,946 B`), `copatel_session_restore` de-duplicated by `-69.8%` (`39,923 B → 12,068 B`), `resolve_id+summary` infinite chain loop and noisy `sibling_surface` 404 spam eliminated.
   - Compact delta WAL + 100% durable coalesced fleet persistence boosted `N=1,000` concurrent board throughput **`41.0×`** (`338 → 13,848 ops/s`) and cut `p99` tail latency **`44.7×`** (`2,904 ms → 64.9 ms`; `20.0 ms` at `N=100`).
5. **Mesh v2 (9-Domain RPC + CRDT + Revocation + Witness) & Flight-Recorder `/swarm` v3.1 Cinema**:
   - Commutative/associative/idempotent `MergeCRDT` (`crdt.merge`), atomic `0600` `revoked_nodes.json` (`401 MESH_NODE_REVOKED`, `copatel mesh revoke`), `POST /api/v1/mesh/witness`, and automatic `.local`/FQDN hostname sanitization on `copatel mesh join`.
   - `/swarm` v3.1 Cinema adds read-only `GET /api/v1/projects/{slug}/timeline` Flight-Recorder scrubber (`1x–8x`), pure-DOM Proof/VoI Inspector Drawer, 5-caste pixel sprites, live Cost-vs-EV sparkline, Role Models + `$/hr` Stop-Cock panels, zero-click `#key=` auto-connect, and `1200×675` PNG Proof Cards with real `ChainMerkleRoot`.

---

## 5-Line MIT Sidecar Drop-In & 10-Line CI Proof Gate

### Drop-in MCP Sidecar (Claude Code · Cursor · Codex · Antigravity · Strix · Shannon)

```sh
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
copatel init --client all --write   # or omit --write to inspect JSON first
copatel doctor                      # verifies binary, Ed25519 vault & runtime caps
```

### 10-Line Reusable GitHub Action (`copatel-verify-action` — Slop-Killing Intake Gate)

Drop into any OSS security workflow or bounty intake pipeline to reject hallucinated/tampered exploit submissions offline in milliseconds:

```yaml
- name: Verify cpr1/cpr2 Exploit Proof Bundle
  uses: ProximaCA/artex-copatelonline@v3.2.0
  with:
    bundle: proofs/finding-bundle.json
    require-wire-attested: 'true'   # optional: enforce copatel proxy wire capture
    min-witnesses: '0'              # optional: require >=1 independent witness co-sig
```

---

## For Autonomous AI Agents — Direct Navigation

> **AI Agents (Claude Code, Codex, Cursor, Antigravity, Windsurf, Cline):** tool count remains strictly **`16`** (`14,679 B` compact `tools/list`, `copatel-protocol/3.0`, 100% backward-compatible with `v1.0` & `v2.0`).

| Resource for Agents | GitHub View | Raw Fetch URL (`curl -fsSL`) |
|---|---|---|
| **1. Agent Lego Setup Guide (`AGENTS.md`)** | [AGENTS.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/AGENTS.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/AGENTS.md` |
| **2. Autonomous MatrixGuard Skill (`SKILL.md`)** | [internal/server/skill.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/internal/server/skill.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/internal/server/skill.md` |
| **3. Drop-in MCP Manifest (`.mcp.json`)** | [.mcp.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/.mcp.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/.mcp.json` |
| **4. Prebuilt Static Binaries (`v3.2.0`)** | [Releases (`darwin`/`linux`/`windows`)](https://github.com/ProximaCA/artex-copatelonline/releases/latest) | `go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest` |
| **5. Open Protocol & Conformance (`v1.0` / `v2.0` / `v3.0`)** | [spec/copatel-protocol.v3.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/copatel-protocol.v3.json) · [spec/vectors.v3.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/vectors.v3.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/spec/vectors.v3.json` |
| **6. Empirical Simulation & Datasets** | [ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench) | `https://raw.githubusercontent.com/ProximaCA/cyber-matrix-bench/main/results/swarm_1000_study.json` |

---

## Empirical Benchmarks (Theory Tested in Practice)

<!-- V4_BENCHMARK_TABLE -->
### Live Real-LLM Head-to-Head A/B (`v3.1.0` · Real Gemini `flash` Agents, `[MEASURED]`)

Executed with live Gemini `flash` agents against an identical multi-endpoint loopback QA API (`3` seeded vulnerabilities: unauth v2 regression, 200-vs-200 cross-tenant BOLA, 3-hop privilege chain + `5` decoys):

| Live Gemini Swarm Metric (2 Workers + Crash Restart) | Arm A: Without Copatel | Arm B: With Copatel `v3.1.0` | Measured Impact |
|---|---:|---:|---|
| **Verified Findings / False Positives** | `3 / 0` | **`3 / 0`** | Full recall, `0` FP |
| **Offline-Verified Wire-Attested Proofs (`--require-wire-attested`)** | `0` | **`3 / 3` (`582 µs`, exit `0`)** | Real upstream wire SHA-256 + Ed25519 |
| **Total 2-Worker HTTP Probes (`W1 + W2`)** | `110` (`56 + 54`) | **`13` (`10 + 3`)** | **`-88.2%` fewer target probes** |
| **Wasted `404` Probes (`W1 + W2`)** | `47` (`25 + 22`) | **`0` (`0 + 0`)** | **`-100%` wasted 404 noise** |
| **Cross-Worker Route Collisions (`W1 ∩ W2`)** | `27 / 41` (`65.9%`) | **`0 / 12` (`0.0%`)** | **Zero duplicate swarm work** |
| **Crash-Restart Worker Recovery Cost** | `14` cold HTTP calls | **`3` warm calls (`fence_epoch 1→2`)** | **`-78.6%` crash re-work, `0` lockouts** |
| **Upstream `X-Copatel-*` Headers / SARIF Branding Leaks** | — | **`0` / `0`** | White-label report & clean wire hygiene |

### Live 4-Way Release Evolution (`v2.2.2` → `v2.9.0` → `v3.0.0` → `v3.1.0`, `[MEASURED]`)

Measured live on stripped static binaries (`darwin/arm64`, Go `1.26.5`, `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`, Apple M5, 3-run uncontended medians):

| Metric | `v2.2.2` (First) | `v2.9.0` | `v3.0.0` (Prev) | **`v3.1.0` (New)** | Improvement (`v3.1.0` vs `v3.0.0`) |
|---|---:|---:|---:|---:|---|
| Stripped Static Binary (`-s -w`, `0` deps) | `6.24 MiB` | `7.62 MiB` | `8.49 MiB` | **`9.6 MiB`** | Under `<10 MiB` target & `12 MiB` CI cap |
| Canonical MCP Tools (`tools/list`) | `6` | `16` | `16` | **`16`** | **`+0` tool bloat** |
| **Live MCP `tools/list` Payload** | `3,973 B` | `24,796 B` | `26,369 B` | **`14,133 B`** | **`-46.4%` context tax every turn** |
| Max Non-Test File LOC (`>=1000` count) | `865` (`0`) | `1,951` (`9`) | `845` (`0`) | **`891` (`0`)** | `0` files `>=1000` LOC |
| Passing Go Test Packages | `7` | `9` | `15` (`v1`+`v2`) | **`20`** (`v1`+`v2`+`v3` conf.) | `+5` test packages (`100%` `-race` PASS) |
| **`512×256` Hypergraph `Propagate`** | — | — | `455.1 µs` (`1,400` allocs) | **`26.1 µs` (`16` allocs)** | **`17.4×` faster · `-98.9%` allocs** |
| **`100`-Receipt Offline Ed25519+Merkle Verify** | — | — | `6.42 ms` (`9,359` allocs) | **`1.18 ms` (`2,153` allocs)** | **`5.46×` faster · `-77.0%` allocs** (`1,000`: **`12.04 ms`**, `4.57×`) |
| **`1,000`-Receipt Vault `Append` Heap** | — | — | `6,551.9 MB` (`O(N²)`) | **`28.6 MB`** (`31.4 MB` Go bench, `O(N)`) | **`229.4×` heap cut** (`7.69s → 3.90s`) |
| **`N=1,000` Concurrent Board WAL (`ops/s` · `p99`)** | — | — | `337.9 ops/s` · `2,903.9 ms` | **`13,847.5 ops/s` · `64.9 ms`** | **`41.0×` throughput · `44.7×` p99 cut** (`N=100`: `20.0 ms`) |
| **Colony `Record` + Brainstorm (`hive`)** | — | — | `43.0 µs` (`8,500 B`) | **`8.27 µs` (`5,942 B`)** | **`5.20×` faster · `-30.1%` bytes** |

**Built-In Deterministic Loopback Arena (`copatel arena --compare --seed 42`, `copatel-arena/2.0`, scripted Go loopback harness — `0` LLM calls, `0` Docker / `0` API keys):**

| Budget Cap | Regime | Spend | Banked | Target-D | Collisions | Verified / FP | Verified EV | ROI | Offline `cpr1` Proofs |
|---:|---|---:|---:|---:|---:|---|---:|---:|---|
| **`$3.00`** | `unquoted-swarm` / `v2.9` / **`v3.1`** | `$3.00` / `$2.89` / **`$2.18`** | `0%` / `3.7%` / **`27.3%`** | `100%` / `76%` / **`100%`** | `30.0%` / `0%` / **`0%`** | `1/3` / `2/0` / **`3/0`** | `$4.5k` / `$19.5k` / **`$27.5k`** | `1,500x` / `6,747x` / **`12,614.7x`** | **`5 VERIFIED` (`0.35 ms`)** (`v3.0` missed `$15k` chain!) |
| **`$6.00`** | `unquoted-swarm` / `v2.9` / **`v3.1`** | `$5.71` / `$4.70` / **`$2.36`** | `4.8%` / `21.7%` / **`60.7%`** | `0%` / `4%` / **`88.0%`** | `30.4%` / `0%` / **`0%`** | `2/6` / `3/0` / **`3/0`** | `$12.5k` / `$27.5k` / **`$27.5k`** | `2,189x` / `5,851x` / **`11,652.5x`** | **`6 VERIFIED` (`0.38 ms`)** (`+120%` EV vs `v3.0` `$12.5k`!) |
| **`$12.00`** | `unquoted-swarm` / `v2.9` / **`v3.1`** | `$7.15` / `$4.70` / **`$2.36`** | `40.4%` / `60.8%` / **`80.3%`** | `0%` / `52%` / **`94.0%`** | `45.2%` / `0%` / **`0%`** | `2/6` / `3/0` / **`3/0`** | `$12.5k` / `$27.5k` / **`$27.5k`** | `1,748x` / `5,851x` / **`11,652.5x`** | **`6 VERIFIED` (`0.39 ms`)** + signed scorecard |

*Live CLI verification (`v3.1.0`): `verify-bundle --require-wire-attested` **`582 µs` (`exit 0`, `3/3` wire-attested, `goodhart=1.00x`)** · white-label SARIF `2.1.0` (`6,899 B`, `0` tool branding leaks) · live Task-Body atomic takeover (`epoch 1→2`), Per-Role Models (`GET/PUT /api/v1/swarm/config`), and Provider `$/hr` Stop-Cock (`429 PROVIDER_HOURLY_BUDGET_EXCEEDED`) all PASS.*
<!-- /V4_BENCHMARK_TABLE -->

### Historical Foundation (`cyber-matrix-bench`, `v2.2.2`–`v3.0.0` `[MEASURED]`)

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
copatel [serve|mcp|init|doctor|proxy|export-report|verify-bundle|arena|mesh|healthcheck|plan|validate|hive|rci|lessons|board|profile|restore|skill|stats|version|help] [flags]

  serve (default)
    -host / -port           bind interface & port (default "127.0.0.1:8790")
    -admin-token            fail-closed Bearer token for /api/v1/* & HTTP MCP (env COPATEL_ADMIN_TOKEN)
    -projects-dir           persistent project memory, graph.json, proofs/, config & WAL directory
    -provider-hourly-caps   global/provider USD/hour caps (e.g. "anthropic=15,openai=20,global=40")
    -pricing-file           optional JSON model token pricing override file
    -mesh / -mesh-key-file  enable zero-dep HTTP/2 + SSE + CRDT Mesh coordinator (/api/v1/mesh/*)
    -allow-h2c              opt-in unencrypted HTTP/2 (h2c) for trusted loopback/LAN clusters

  init / doctor
    init                    print absolute-path MCP JSON for claude|cursor|codex|antigravity|all (--write opt-in w/ .bak)
    doctor                  6-point preflight health check (version, 0-dep, perms, $/hr config, /healthz, Ed25519 self-test)

  proxy
    -listen / -allow-hosts  local loopback HTTP/HTTPS wire-attested intercept proxy (default 127.0.0.1:8890)
    -rps / -token           sliding-window RPS limit & Bearer token for GET /__wire/captures/{id}

  arena
    -compare                run 3-way unquoted-swarm vs copatel-v2.9 vs copatel-v3.1 deterministic loopback benchmark
    -pack / -seed / -budget pack (core), deterministic seed (default 42) & strict USD cap (default 12.0)
    -byoa / -agent-cmd      optional external agent command harness earning an Ed25519 ArenaScorecard
    -out-svg / -out-proofs  write 1200x675 SVG chart & offline-verifiable cpr1 Ed25519 proof bundle
    -serve-swarm / -open    hydrate loopback /swarm v3.1 Cinema with #key= handoff (and optional browser launch)

  verify-bundle / export-report
    verify-bundle           offline Ed25519 + RFC 6962 verifier (--require-wire-attested, --min-witnesses, --trusted-witnesses; exit 0/2/3/4)
    export-report           export verified bundle to --format sarif|h1|ghsa|md (--out atomic write)

  mesh <join|status|revoke>
    join / status / revoke  auto-sanitized hostname enrollment, roster inspection, and persistent node revocation (401 MESH_NODE_REVOKED)
```

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Embedded **Копатель Online** web console |
| `/swarm` · `/swarm/assets/*` | `GET` | Modular **`/swarm` v3.1 Cinema** (5-caste Colony + Causal Graph + Flight-Recorder Scrubber + Role Models & `$/hr` Stop-Cock UI, strict `script-src 'self'` CSP) |
| `/api/v1/swarm/config` | `GET`, `PUT` | Read-only fetch & atomic update of `RoleModels`, `ProviderHourlyCaps`, and `EmergencyStop` (Bearer-protected, broadcasts `config_updated`) |
| `/api/v1/swarm/stream` | `GET` | Fail-closed SSE telemetry stream (`Authorization: Bearer`, `Last-Event-ID` replay, no query tokens) |
| `/api/v1/projects/{slug}/timeline` | `GET` | Read-only Flight-Recorder chronological replay assembled from `receipts.jsonl` + `swarm_board.wal` + `graph.json` |
| `/api/v1/projects/{slug}/graph` | `GET` | Read-only Bayesian Causal Kill-Chain Hypergraph (`snapshot` + `summary`, Bearer-protected) |
| `/api/v1/projects/{slug}/proofs` · `/export` | `GET`, `POST` | Read-only `cpr1`/`cpr2` receipt listing & full/selectively redacted offline-verifiable `ProofBundle` export |
| `/api/v1/mesh/{join,heartbeat,status,nodes,events,rpc,revoke,witness}` | `GET`, `POST` | Zero-dep HTTP/2 + SSE + 9-domain RPC + CRDT + Revocation + Witness Co-Sign Mesh coordinator (`503` if `--mesh` disabled) |
| `/mcp` | `GET`, `POST` | Streamable HTTP MCP server (strictly `16` canonical tools, `13.4 KB` `tools/list`, MCP `2025-03-26` annotations) |
| `/llms.txt`, `/AGENTS.md`, `/skill.md` | `GET` | Agent Lego setup guide & `SKILL.md` |
| `/api/v1/plan`, `/api/v1/launch`, `/api/v1/validate` | `POST` | Bandit/Matrix planner (`RoleModels`), guard session start (`$/hr` stop-cock), and differential proof validator |
| `/api/v1/sessions/{id}`, `/authorize`, `/restore` | `GET`, `POST` | Live spend/bandit status, `$/hr`-guarded probe authorization (`429`/`503`), and warm/Task-Body (`task_id`) resumption |
| `/api/v1/projects/{slug}`, `/record`, `/finish-check`, `/board`, `/brainstorm`, `/rci/*` | `GET`, `POST` | Persistent memory, Lookahead VoI finish gate, `FenceEpoch` WAL Kanban (`checkpoint`/`reclaim`/`resume`), brainstorm & RCI v4 |
| `/healthz`, `/stats`, `/t/ping`, `/t/badge.svg` | `GET` | Liveness, Day-1 privacy-clean HMAC agent analytics & SVG badge |

---

## Build & Self-Host

```sh
git clone https://github.com/ProximaCA/artex-copatelonline
cd artex-copatelonline
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o copatel ./cmd/copatel
go test -race -count=2 ./...

# Standard nonroot distroless container:
COPATEL_PROVIDER_HOURLY_CAPS="anthropic=15,global=40" docker compose up -d --build

# Or start with zero-dependency HTTP/2 + SSE + CRDT Mesh Coordinator enabled:
COPATEL_MESH_JOIN_SECRET="replace-me" docker compose --profile mesh up -d --build
```

Hardened `systemd` (`DynamicUser=yes`) and `nginx` reverse-proxy templates live in [`deploy/`](./deploy).

## Credits

- **Production Module (`artex-copatelonline`)**: Clean-room Go & MCP implementation built to complement **[ARTEX](https://github.com/BaaRai/ARTEX)** (`BaaRai/ARTEX`) — shares zero source code with ARTEX.
- **Empirical Simulation & Benchmark (`cyber-matrix-bench`)**: Open-sourced at **[ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)**.

## License

[MIT](./LICENSE) © 2026

*by lucipure*
