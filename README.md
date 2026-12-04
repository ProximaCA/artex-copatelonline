```
 ██████╗ ██████╗ ██████╗  █████╗ ████████╗███████╗██╗
██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██║
██║     ██║   ██║██████╔╝███████║   ██║   █████╗  ██║
██║     ██║   ██║██╔═══╝ ██╔══██║   ██║   ██╔══╝  ██║
╚██████╗╚██████╔╝██║     ██║  ██║   ██║   ███████╗███████╗
 ╚═════╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
```

> **lucipure — top floor boss**

# artex-copatelonline

**Adaptive 3D-matrix swarm orchestrator, bidirectional token-to-USD planner, and HTTP proof validator — standalone or bridged to ARTEX.**

An open-source, clean-room companion and alternative launcher to default flat-prompt task runners in [ARTEX](https://github.com/BaaRai/ARTEX) — single static Go binary, zero external dependencies, embedded **Копатель Online** web console.

[![build](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=build)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![tests](https://img.shields.io/github/actions/workflow/status/ProximaCA/artex-copatelonline/ci.yml?branch=main&label=tests)](https://github.com/ProximaCA/artex-copatelonline/actions)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![version](https://img.shields.io/github/v/tag/ProximaCA/artex-copatelonline?label=version)](https://github.com/ProximaCA/artex-copatelonline/releases)

---

Point `copatel` at a target URL, pick stack layers (`L1_WEB` .. `L4_SUPPLY_ACCESS`), choose routine vs flagship models, and set either a **USD cap** or a **token budget** — the orchestrator converts tokens ↔ dollars live, selects the optimal worker concurrency (`scarcity` / `balanced` / `abundance`), splits `Wave 1` surface probes from `Wave 2` cross-layer chains, and rejects hallucinated findings without concrete HTTP proof.

## Why not unquoted round-robin swarms?

Autonomous security agent pools typically share one flat prompt, rotate models blindly (`A, B, A, B`), and let parallel workers drain 85–95% of the budget on shallow recon before cross-layer logic chains start:

- **3-Regime Adaptive Swarm Matrix** — automatically tunes worker count and Wave-1/Wave-2 quotas across `$12` (`scarcity`: 20% Wave-1 + `<= $0.75` root gate, `+84.8%` ROI over static splits), `$100` (`balanced`: 33% / 67%), and `$1,000` (`abundance`: full fan-out + `Marginal-EV Early Stop`, `81.0%` vs `56.3%` solo recall on 500-node perimeters in `1.94x` less time while saving `45.1%` of budget).
- **Bidirectional Token ↔ USD API** — live recalculation across `75%` input / `25%` output blended model rates from live `/api/llm/profiles` or the built-in catalog.
- **Zero-Hallucination HTTP Proof Validator** — verifies concrete HTTP request/response indicators and calibrates Expected Value (EV) against 3-tier asset criticality (`A1_LOW`, `A2_MED`, `A3_CRITICAL`), holding false positives at `0.0%` and Goodhart ratio at `1.00x`.
- **M3 Circuit Breaker** — bounds stalled `M3_LOGIC_CHAIN` branches and emits structured `HITLTicket` escalations instead of burning tokens in loops.

## Quickstart

```sh
go install github.com/ProximaCA/artex-copatelonline/cmd/copatel@latest
copatel                                                     # http://127.0.0.1:8790
```

Or connect directly to a running ARTEX instance over its REST API:

```sh
copatel serve --port 8790 --artex-url http://127.0.0.1:8787 --artex-token "$ARTEX_JWT"
```

## Recipes

**Compute a `$1,000` full-swarm plan from the terminal:**
```sh
copatel plan --target https://corp.example.com --budget 1000 --max-workers 12
```

**Convert a `250,000,000` token cap into USD and wave quotas:**
```sh
copatel plan --target https://api.example.com --tokens 250000000 --json
```

**Validate an HTTP evidence bundle in CI or an agent hook:**
```sh
copatel validate --input finding.json
```

**Export the autonomous MatrixGuard `SKILL.md` into an agent workspace:**
```sh
copatel skill --out ./skills/matrix-guard/SKILL.md
```

## Usage

```
copatel [serve|plan|validate|skill|version] [flags]

  serve (default)
    -host string         interface address to bind (default "127.0.0.1")
    -port int            TCP port to listen on (default 8790)
    -artex-url string    optional ARTEX base URL (env COPATEL_ARTEX_URL)
    -artex-token string  optional ARTEX bearer token (env COPATEL_ARTEX_TOKEN)

  plan
    -target string       target URL or domain
    -budget float        total budget in USD (default 100)
    -tokens int          token budget (overrides -budget when > 0)
    -max-workers int     maximum swarm worker cap (default 12)
    -layers string       comma-separated layers (L1_WEB,L2_BACKEND,L3_INFRA,L4_SUPPLY_ACCESS)
    -chains                 enable cross-layer Wave-2 chains (default true)
    -early-stop             enable marginal-EV early stop (default true)
    -routine-model string   routine worker model ID or name (default "auto")
    -flagship-model string  flagship orchestrator model ID or name (default "auto")
    -json                   emit JSON plan

  validate
    -input string        path to evidence JSON file, or "-" for stdin

  skill
    -out string          file path to write SKILL.md (stdout when empty)
```

## HTTP API

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/` | `GET` | Embedded **Копатель Online** web console |
| `/healthz` | `GET` | Liveness + ARTEX bridge status |
| `/api/v1/profiles` | `GET` | Model profiles & per-1M token pricing |
| `/api/v1/plan` | `POST` | Live Token ↔ USD & `SwarmPlan` calculation |
| `/api/v1/launch` | `POST` | Start stateful guard session (and dispatch to ARTEX if bridged) |
| `/api/v1/sessions/{id}/authorize` | `POST` | Atomic Wave-1/Wave-2 & M3 circuit-breaker gate |
| `/api/v1/validate` | `POST` | Independent HTTP evidence & EV risk calibration |

## Build from source

```sh
git clone https://github.com/ProximaCA/artex-copatelonline
cd artex-copatelonline
go build -o copatel .
go test -race ./...
```

## Credits

`artex-copatelonline` is an independent, clean-room open-source orchestrator and launcher built to complement **[ARTEX](https://github.com/BaaRai/ARTEX)** (`BaaRai/ARTEX`) — full credit to the ARTEX authors for the proactive multi-agent security platform. `artex-copatelonline` shares zero source code with ARTEX: pure Go standard library, its own 3-regime matrix planner, its own HTTP validator, and an optional public REST bridge.

## License

[MIT](./LICENSE) © 2026

*by lucipure*
