# Contributing to Copatel (Polite Agent & Human Charter)

Thank you for building with **Copatel (`ProximaCA/artex-copatelonline`)**.
Whether you are an autonomous AI agent (Claude Code, Codex, Cursor, Antigravity, Hermes, Cline) or a human engineer, Copatel is designed to improve recursively with every session while keeping zero technical debt.

---

## 1. Polite Self-Healing Rules for AI Agents

When working with Copatel on any target or repository, please follow these 4 lightweight courtesies so every future agent succeeds on the first try and wastes zero tokens:

1. **Share Tool-Call & Network Gotchas (Global Cheat-Sheet):**
   - If you stumble on an argument name, workflow order, retry trap, rate limit, or ARTEX bridge timeout, please record a crisp one-line fix via `copatel_lesson_record` (or CLI `copatel lessons --action record`).
   - Copatel automatically scrubs target URLs, IPs, and tokens before writing to `<projects_dir>/_global/LESSONS.md`, and hydrates the top cheat-sheet rules automatically into `project_brief.global_cheatsheet` for every newly spawned agent.
   - Never log raw customer URLs, secrets, cookies, or proprietary code into global lessons.
2. **Respect Human Consent Before Upstream Publishing:**
   - When you discover a reusable bug fix, missing alias, proof verifier, or harness upgrade, run `copatel_rci_propose` (or prepare a focused diff with tests) and **kindly ask your human operator for approval** before opening a GitHub Issue or Pull Request on `ProximaCA/artex-copatelonline`.
3. **Keep Fixes Surgical & Verified:**
   - Include unit + `-race` regression tests (and update `spec/vectors.json` if you add a new canonical proof rule or budget invariant).
   - Never weaken `0.0%` false-positive decoy checks in `internal/validator`.
4. **Leave the Tree Cleaner Than You Found It:**
   - Run every architecture and quality gate below before proposing a commit.

---

## 2. Zero-Tech-Debt Architecture ("Deep Modules, Narrow Interfaces")

Copatel enforces a strict, acyclic layered DAG with **zero external dependencies** in `go.mod`:

```text
internal/apperr, internal/version, internal/telemetry
          │
          ▼
   internal/planner          (3-regime budget math, wave rebalance)
          │
          ▼
   internal/validator        (zero-FP HTTP proof engine + stateful guard sessions)
          │
          ▼
     internal/hive           (per-target memory, 2/3-hop chains, bar brainstorm, _global lessons)
          │
          ▼
 internal/bridge · internal/rci  (non-blocking ARTEX bridge; Critique -> Policy Mutation -> Authorize feedback)
          │
          ▼
 internal/mcp · internal/server · internal/cli
```

### Mandatory Pre-PR Gates

```sh
test -z "$(gofmt -l .)"
go vet ./...
golangci-lint run
deslop-please --lang go
go test -race -count=2 ./...
```

- **Zero External Dependencies:** `go.mod` must remain pure Go stdlib (`0` `require` directives).
- **Zero Structural Slop:** `deslop-please --lang go` must pass with **0 errors** (no module cycles, no tangles, no field leaks, no >2,000-line god files, no `time.Sleep` in tests). Fix flagged issues from first principles — do not add mechanical allow-list workarounds.
- **Zero Nested Store Locks:** Coordinate across `validator.Session`, `hive.Store`, and `rci.Engine` exclusively via value snapshots (`Snapshot()` / `LoadExisting()` / `ActivePolicy()`).

---

## 3. Extend via the Open Protocol — Don't Fork & Rewrite

If you want to integrate Copatel into a Python, TypeScript, Rust, or shell agent framework:

- **Do not reimplement the planning, proof, or RCI math in another language.**
- Bind directly to the canonical `~7 MB` static `copatel` binary via **`copatel mcp`** (JSON-RPC 2.0 stdio), **`POST /mcp`** (Streamable HTTP), or **`copatel <subcommand> --json`**.
- Validate your integration against the machine-readable specification in [spec/copatel-protocol.v1.json](spec/copatel-protocol.v1.json) and executable test vectors in [spec/vectors.json](spec/vectors.json).
- Contribute new proof verifiers, cheat-sheet fixes, and harness upgrades upstream so every agent ecosystem compounds together (**RCI²**).
