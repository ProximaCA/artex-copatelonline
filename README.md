```
 ██████╗ ██████╗ ██████╗  █████╗ ████████╗███████╗██╗
██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██║
██║     ██║   ██║██████╔╝███████║   ██║   █████╗  ██║
██║     ██║   ██║██╔═══╝ ██╔══██║   ██║   ██╔══╝  ██║
╚██████╗╚██████╔╝██║     ██║  ██║   ██║   ███████╗███████╗
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
```

# artex-copatelonline (`v4.0.0`)

**Mathematically governed autonomous security swarm orchestrator — Empirical-Bayes Bandit EV-Engine, Smith–Kadane Causal Kill-Chain Hypergraph, Wire-Attested `cpr2` Ed25519 Merkle Proof Vault, Task-Body Session Resumption, Per-Role Model Config & Provider `$/hour` Stop-Cock, Zero-Dep HTTP/2 + SSE + CRDT Mesh, and Flight-Recorder `/swarm` v4 Cinema in a single pure Go 1.26 static binary (`0` external dependencies, strictly `16` MCP tools).**

An open-source, clean-room orchestrator and companion launcher for [ARTEX](https://github.com/BaaRai/ARTEX), backed by reproducible empirical research in **[cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench)** and offline-verifiable local reproduction via `copatel arena --compare`.

[![build](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=build)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![tests](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=tests)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![version](https://img.shields.io/github/v/tag/ProximaCA/artex-copatelonline?label=version)](https://github.com/ProximaCA/artex-copatelonline/releases)
[![simulation](https://img.shields.io/badge/empirical_benchmark-cyber--matrix--bench-2ea043)](https://github.com/ProximaCA/cyber-matrix-bench)

![Copatel 3D Matrix Cube & Two-Wave Autonomous AI Swarm Architecture](./assets/hero_architecture.jpg)

---

## 60-Second Local Proof (`copatel arena --compare`)

Reproduce a seeded 3-way loopback security campaign (`unquoted-swarm` vs. `copatel-v2.9` vs. `copatel-v4.0`) on your own machine — including tight `$6` budget Smith–Kadane 3-hop chain recovery, Ed25519 Merkle proof sealing, offline verification, and SARIF 2.1.0 export — with zero Docker and zero API keys:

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

# 4) Or launch live hydrated /swarm v4 Cinema directly from an arena run
copatel arena --compare --seed 42 --serve-swarm --open
```

---

## What's New in v4.0.0 (Still `0` External Deps, Strictly `16` MCP Tools)

1. **Math Core v4 (`internal/bandit`, `internal/graph`, `internal/planner`, `internal/rci`)**:
   - **Empirical-Bayes Hierarchical Log-Odds Partial Pooling (`M1`)** + **Two-Sided Bernoulli CUSUM-LLR Changepoint Soft-Reset (`M4`)** for `~4×` faster WAF/hotfix adaptation.
   - **Smith–Kadane $O(k \log k)$ Multi-Step Conjunctive Lookahead VoI (`M2`)** + **Tarjan Biconnected Cutset Pruning** (`512×256` hypergraph propagation cut **`17.4×`**, down to **`26.1 µs/op` / `16 allocs`**), eliminating premature halts on `$15k` 3-hop chains under tight `$3–$6` budgets.
   - **Idempotent KL-Trust-Region Anchored RCI Priors (`M5`)** + unbiased Wave-1 share & smooth $C^\infty$ budget scaling (`M7`) + auto-volatile two-sample JSON diff (`0.0%` FP preserved).
2. **Wire-Attested Intercept Proxy (`copatel proxy`) & Proof Vault v2 (`internal/proof`, `internal/cli/proxy`)**:
   - Pure-Go loopback HTTP/HTTPS intercept proxy (`--allow-hosts`, SSRF dialer guard, RPS limiter, `$/hr` stop-cock) hashing authentic upstream HTTP wire bytes + `tls_peer_cert_sha256` into `cpr2` `WireWitness` receipts.
   - **Explicit Trust-Boundary Distinction:** A local `copatel proxy` (`capture_source: "proxy_wire"`) cryptographically defeats **LLM prompt-injection & hallucinated evidence** (the model cannot fabricate upstream HTTP responses). Against an **adversarial host/prover**, add independent external coordinator witness co-signatures (`POST /api/v1/mesh/witness` verified via `--min-witnesses` & `--trusted-witnesses`).
   - Replaced $O(N^2)$ vault rewrite with $O(1)$ `O_APPEND` + truncate-rollback (`1,000`-receipt append heap cut **`229×`**: `6,552 MB → 28.6 MB`; `31.4 MB` in Go bench), parallelized Ed25519 verification (**`1.18 ms`** for 100 receipts / **`12.04 ms`** for 1,000 receipts, **`4.6–5.5×` faster**), added compact `~4 KB` single-finding RFC 6962 `FindingProof` excerpts, and added `copatel export-report --format sarif|h1|ghsa`.
3. **Operator Control Plane — Task-Body Resume, Per-Role Models & Provider `$/hour` Stop-Cock**:
   - **Task-Body Session Resumption:** `copatel_swarm_board(action="checkpoint"|"reclaim"|"resume")` persists structured `resume_body` (`facts`, `leads`, `dead_ends`, `scratchpad`, `last_step`, `timeout_count`) directly on Kanban tasks, restorable via `copatel_session_restore(task_id=...)` so timed-out workers resume with zero cold re-discovery.
   - **Per-Role Model Config (Zero SQL):** Manage `scout`, `forager`, `alchemist`, `critic`, `wave1`, `wave2`, `default` models via `/swarm` v4 UI or `GET/PUT /api/v1/swarm/config` (atomic `0600` JSON, auto-applied on `/api/v1/plan`, `/api/v1/launch`, and MCP).
   - **Global Provider `$/hour` Stop-Cock:** Rolling 60-minute USD/hour spend caps (`COPATEL_PROVIDER_HOURLY_CAPS` or `/swarm` UI gauges) + instant 1-click **Emergency Stop** enforced fail-closed across MCP, HTTP (`429 Retry-After` / `503 EMERGENCY_STOP_ACTIVE`), and `copatel proxy`.
4. **MCP Schema Diet (`-49.2%` Context Tax Every Turn) & Coalesced Delta WAL**:
   - Serialized `tools/list` cut from `26,369 B` to **`13,393 B`** (`13,437 B` wire; strictly `16` tools, `0` advertised alias clutter, `100%` runtime alias acceptance, JSON Schema `enum`/`required` + MCP `2025-03-26` `annotations`).
   - Compact delta WAL + 100% durable coalesced fleet persistence boosted `N=1,000` concurrent board throughput **`41.0×`** (`338 → 13,848 ops/s`) and cut `p99` tail latency **`44.7×`** (`2,904 ms → 64.9 ms`; `20.0 ms` at `N=100`).
5. **Mesh v2 (9-Domain RPC + CRDT + Revocation + Witness) & Flight-Recorder `/swarm` v4 Cinema**:
   - Commutative/associative/idempotent `MergeCRDT` (`crdt.merge`), atomic `0600` `revoked_nodes.json` (`401 MESH_NODE_REVOKED`, `copatel mesh revoke`), `POST /api/v1/mesh/witness`, and automatic `.local`/FQDN hostname sanitization on `copatel mesh join`.
   - `/swarm` v4 Cinema adds read-only `GET /api/v1/projects/{slug}/timeline` Flight-Recorder scrubber (`1x–8x`), pure-DOM Proof/VoI Inspector Drawer, 5-caste pixel sprites, live Cost-vs-EV sparkline, Role Models + `$/hr` Stop-Cock panels, zero-click `#key=` auto-connect, and honest `1200×675` PNG Proof Cards with real `ChainMerkleRoot` + `WIRE ATTESTED` badge.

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
  uses: ProximaCA/artex-copatelonline@v4.0.0
  with:
    bundle: proofs/finding-bundle.json
    require-wire-attested: 'true'   # optional: enforce copatel proxy wire capture
    min-witnesses: '0'              # optional: require >=1 independent witness co-sig
```

---

## For Autonomous AI Agents — Direct Navigation

> **AI Agents (Claude Code, Codex, Cursor, Antigravity, Windsurf, Cline):** tool count remains strictly **`16`** (`13,393 B` compact `tools/list`, `copatel-protocol/3.0`, 100% backward-compatible with `v1.0` & `v2.0`).

| Resource for Agents | GitHub View | Raw Fetch URL (`curl -fsSL`) |
|---|---|---|
| **1. Agent Lego Setup Guide (`AGENTS.md`)** | [AGENTS.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/AGENTS.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/AGENTS.md` |
| **2. Autonomous MatrixGuard Skill (`SKILL.md`)** | [internal/server/skill.md](https://github.com/ProximaCA/artex-copatelonline/blob/main/internal/server/skill.md) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/internal/server/skill.md` |
| **3. Drop-in MCP Manifest (`.mcp.json`)** | [.mcp.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/.mcp.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/.mcp.json` |
| **4. Prebuilt Static Binaries (`v4.0.0`)** | [Releases (`darwin`/`linux`/`windows`)](https://github.com/ProximaCA/artex-copatelonline/releases/latest) | `go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest` |
| **5. Open Protocol & Conformance (`v1.0` / `v2.0` / `v3.0`)** | [spec/copatel-protocol.v3.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/copatel-protocol.v3.json) · [spec/vectors.v3.json](https://github.com/ProximaCA/artex-copatelonline/blob/main/spec/vectors.v3.json) | `https://raw.githubusercontent.com/ProximaCA/artex-copatelonline/main/spec/vectors.v3.json` |
| **6. Empirical Simulation & Datasets** | [ProximaCA/cyber-matrix-bench](https://github.com/ProximaCA/cyber-matrix-bench) | `https://raw.githubusercontent.com/ProximaCA/cyber-matrix-bench/main/results/swarm_1000_study.json` |

---

## Empirical Benchmarks (Theory Tested in Practice)

<!-- V4_BENCHMARK_TABLE -->
### Live 4-Way Release Evolution (`v2.2.2` → `v2.9.0` → `v3.0.0` → `v4.0.0`, `[MEASURED]`)

Measured live on stripped static binaries (`darwin/arm64`, Go `1.26.5`, `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`, Apple M5, 3-run uncontended medians):

| Metric | `v2.2.2` (First) | `v2.9.0` | `v3.0.0` (Prev) | **`v4.0.0` (New)** | Improvement (`v4.0.0` vs `v3.0.0`) |
|---|---:|---:|---:|---:|---|
| Stripped Static Binary (`-s -w`, `0` deps) | `6.24 MiB` | `7.62 MiB` | `8.49 MiB` | **`9.55 MiB`** (`10,014,354 B`) | `+12.5%` (under `<10 MiB` target & `12 MiB` CI cap) |
| Canonical MCP Tools (`tools/list`) | `6` | `16` | `16` | **`16`** | **`+0` schema bloat** |
| **Live MCP `tools/list` Payload** | `3,973 B` | `24,796 B` | `26,369 B` | **`13,393 B`** (`13,437 B` wire) | **`-49.2%` context tax every turn** |
| Max Non-Test File LOC (`>=1000` count) | `865` (`0`) | `1,951` (`9`) | `845` (`0`) | **`849` (`0`)** | `0` files `>=1000` LOC (`80` non-test files) |
| Passing Go Test Packages | `7` | `9` | `15` (`v1`+`v2`) | **`19`** (`v1`+`v2`+`v3` conf.) | `+4` test packages (`100%` PASS) |
| **`512×256` Hypergraph `Propagate`** | — | — | `455.1 µs` (`1,400` allocs) | **`26.1 µs` (`16` allocs)** | **`17.4×` faster · `-98.9%` allocs** |
| **`100`-Receipt Offline Ed25519+Merkle Verify** | — | — | `6.42 ms` (`9,359` allocs) | **`1.18 ms` (`2,153` allocs)** | **`5.46×` faster · `-77.0%` allocs** (`1,000`: **`12.04 ms`**, `4.57×`) |
| **`1,000`-Receipt Vault `Append` Heap** | — | — | `6,551.9 MB` (`O(N²)`) | **`28.6 MB`** (`31.4 MB` Go bench, `O(N)`) | **`229.4×` heap cut** (`7.69s → 3.90s`) |
| **`N=1,000` Concurrent Board WAL (`ops/s` · `p99`)** | — | — | `337.9 ops/s` · `2,903.9 ms` | **`13,847.5 ops/s` · `64.9 ms`** | **`41.0×` throughput · `44.7×` p99 cut** (`N=100`: `20.0 ms`) |
| **Colony `Record` + Brainstorm (`hive`)** | — | — | `43.0 µs` (`8,500 B`) | **`8.27 µs` (`5,942 B`)** | **`5.20×` faster · `-30.1%` bytes** |

**Built-In Reproducible Arena (`copatel arena --compare --seed 42`, `copatel-arena/2.0`, `0` Docker / `0` API keys):**

| Budget Cap | Regime | Spend | Banked | Target-D | Collisions | Verified / FP | Verified EV | ROI | Offline `cpr1` Proofs |
|---:|---|---:|---:|---:|---:|---|---:|---:|---|
| **`$3.00`** | `unquoted-swarm` / `v2.9` / **`v4.0`** | `$3.00` / `$2.89` / **`$2.18`** | `0%` / `3.7%` / **`27.3%`** | `100%` / `76%` / **`100%`** | `30.0%` / `0%` / **`0%`** | `1/3` / `2/0` / **`3/0`** | `$4.5k` / `$19.5k` / **`$27.5k`** | `1,500x` / `6,747x` / **`12,614.7x`** | **`5 VERIFIED` (`0.35 ms`)** (`v3.0` missed `$15k` chain!) |
| **`$6.00`** | `unquoted-swarm` / `v2.9` / **`v4.0`** | `$5.71` / `$4.70` / **`$2.36`** | `4.8%` / `21.7%` / **`60.7%`** | `0%` / `4%` / **`88.0%`** | `30.4%` / `0%` / **`0%`** | `2/6` / `3/0` / **`3/0`** | `$12.5k` / `$27.5k` / **`$27.5k`** | `2,189x` / `5,851x` / **`11,652.5x`** | **`6 VERIFIED` (`0.38 ms`)** (`+120%` EV vs `v3.0` `$12.5k`!) |
| **`$12.00`** | `unquoted-swarm` / `v2.9` / **`v4.0`** | `$7.15` / `$4.70` / **`$2.36`** | `40.4%` / `60.8%` / **`80.3%`** | `0%` / `52%` / **`94.0%`** | `45.2%` / `0%` / **`0%`** | `2/6` / `3/0` / **`3/0`** | `$12.5k` / `$27.5k` / **`$27.5k`** | `1,748x` / `5,851x` / **`11,652.5x`** | **`6 VERIFIED` (`0.39 ms`)** + signed scorecard |

*Standalone CLI verification (`copatel_v400` on `arena-proofs-v4.json`): `doctor` `6/6 OK` (`230 µs`) · `verify-bundle` **`455 µs` (`exit 0`, `goodhart=1.00x`)**, body tamper `16 µs` (`exit 2`), chain tamper `264 µs` (`exit 3`), bad pubkey `3 µs` (`exit 4`) · `export-report --format sarif` valid SARIF `2.1.0` (`7,620 B`, `3` results) · live Task-Body Resume (`epoch 1→3`), Per-Role Models (`GET/PUT /api/v1/swarm/config`), and Provider `$/hr` Stop-Cock (`429 PROVIDER_HOURLY_BUDGET_EXCEEDED`) all PASS.*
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
    -rps / -token           sliding-window RPS limit & Bearer token for GET /__copatel/captures/{id}

  arena
    -compare                run 3-way unquoted-swarm vs copatel-v2.9 vs copatel-v4.0 loopback benchmark
    -pack / -seed / -budget pack (core|full), deterministic seed (default 42) & strict USD cap (default 12.0)
    -byoa / -agent-cmd      optional external agent command harness earning an Ed25519 ArenaScorecard
    -out-svg / -out-proofs  write 1200x675 SVG chart & offline-verifiable cpr1/cpr2 Ed25519 proof bundle
    -serve-swarm / -open    hydrate loopback /swarm v4 Cinema with #key= handoff (and optional browser launch)

  verify-bundle / export-report
    verify-bundle           offline Ed25519 + RFC 6962 verifier (--require-wire-attested, --min-witnesses, --trusted-witnesses; exit 0/2/3/4)
    export-report           export verified bundle to --format sarif|h1|ghsa|md (--out atomic write)

  mesh <join|status|revoke>
    join / status / revoke  auto-sanitized hostname enrollment, roster inspection, and persistent node revocation (401 MESH_NODE_REVOKED)
```

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Embedded **Копатель Online** web console |
| `/swarm` · `/swarm/assets/*` | `GET` | Modular **`/swarm` v4 Cinema** (5-caste Colony + Causal Graph + Flight-Recorder Scrubber + Role Models & `$/hr` Stop-Cock UI, strict `script-src 'self'` CSP) |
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
