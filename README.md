# 🛡️ Autonomous SecOps & Identity Incident Responder (`secops-identity-sentinel`)
### Principal Architect Visual Overview, Deterministic Guardrail Architecture & Navigation Hub

[![Enterprise CI/CD Gate](https://github.com/jayzamindar/secops-identity-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jayzamindar/secops-identity-sentinel/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-success.svg)](https://github.com/jayzamindar/secops-identity-sentinel)
[![Python 3.13+](https://img.shields.io/badge/python-3.13+-blue.svg)](https://www.python.org/downloads/)
[![Coverage](https://img.shields.io/badge/coverage-92.33%25-brightgreen.svg)]()
[![Tests](https://img.shields.io/badge/tests-292_passed-brightgreen.svg)]()
[![Phases](https://img.shields.io/badge/Phases_0--13-Certified-success.svg)]()
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Gemini 3.8 Flash High](https://img.shields.io/badge/Gemini-3.8_Flash_High-4285F4.svg)](https://ai.google.dev/)
[![SQLite WAL Concurrency](https://img.shields.io/badge/SQLite-WAL_MVCC-003B57.svg)](https://www.sqlite.org/wal.html)
[![MCP Protocol](https://img.shields.io/badge/MCP-secops://-8A2BE2.svg)](https://modelcontextprotocol.io)
[![Standard Enterprise Cloud](https://img.shields.io/badge/Deploy-AWS_/_Azure_/_K8s-orange.svg)]()

---

## What This Project Does & Why It Matters

### The Problem (Unchecked Autonomous SecOps & Identity Blast Radius)
In modern cloud environments, identity is the primary attack surface—attackers hijack OAuth sessions, brute-force credentials, and escalate IAM privileges in seconds. While autonomous LLM bots can triage noisy CloudTrail and IdP logs faster than human analysts, **unguarded autonomous remediation introduces catastrophic operational risk**:
- **Hallucinated Destructive Commands:** An LLM can invent invalid CLI flags, grant wildcard IAM permissions (`"Action": "*"`), or succumb to "Trojan Log" prompt injections embedded in `User-Agent` or OAuth `scope` strings.
- **Control-Plane Lockout:** An automated bot may attempt to suspend `break-glass-admin` or `control-plane-root` identities during an incident, locking operators out of their own cloud accounts.
- **Network Blackholes:** Blocking broad CIDR prefixes such as `0.0.0.0/0`, RFC1918 private subnets, or cloud instance metadata (`169.254.0.0/16`) can take down entire production clusters.
- **Unsafe Credential Rollbacks:** Automatically re-enabling a revoked OAuth session or rotated API key during rollback re-exposes compromised credentials.

### The Solution (Deterministic-First Identity Containment Gateway)
`secops-identity-sentinel` is a **zero-trust, deterministic-first identity containment gateway** built on a Dual-Layer Guardrail Architecture:
1. **3-Tier Resilient AI Cascade:** Triages telemetry batches through `Gemini 3.8 Flash High` (`reasoner/client.py`) → `OpenRouter` (`reasoner/openrouter.py`, stripping `<think>` tags) → offline `DeterministicHeuristicsEngine` (`heuristics/engine.py`), backed by a `RAMWatchdog` (`1750MB` threshold) and cost circuit breaker.
2. **Deterministic Velocity & Anomaly Detectors:** Evaluates impossible travel (`heuristics/impossible_travel_rules.py`), credential stuffing (`heuristics/credential_stuffing_rules.py`), privilege escalation (`heuristics/privilege_escalation_rules.py`), and CIDR/break-glass blast radius (`heuristics/blast_radius_rules.py`, `heuristics/catalog.py`).
3. **Fail-Closed `GuardrailEngine` & Unconditional Overwrite:** Validates every proposed action against a closed 7-verb `ActionType` allowlist (`guardrails/engine.py`), enforces break-glass and CIDR safety floors, and unconditionally overwrites `iam_policy`, `cli_command`, and `rollback` using deterministic Python templates (`guardrails/rollback.py`, `guardrails/iam_policy.py`)—routing credential rollbacks strictly to human-gated ITSM tickets.
4. **Canonical HMAC-SHA256 Signing & Tamper-Evident Ledger:** Seals every plan with canonical JSON (`sort_keys=True, separators=(',', ':')`), SHA-256 digest, HMAC-SHA256 signature, strict `<= 300s` TTL, and `plan_id` idempotency (`guardrails/signing.py`), then persists audit trails to SQLite WAL (`ledger/db.py`) and daily-rotated JSONL logs (`ledger/audit_logger.py`).

### Real-World Enterprise Use Cases

| Enterprise Scenario | Threat Signal & Telemetry Pattern | Deterministic Containment & Safety Guarantee | Primary Code Path |
|---|---|---|---|
| **1. Impossible Travel & Compromised OAuth Sessions** | Same principal authenticates across distant geos (`> 900 km/h` Haversine velocity) with anomalous API discovery bursts | Proposes `REVOKE_SESSION` + `ENFORCE_STEP_UP_MFA`; overwrites rollback with human-gated ITSM ticket (never auto-reactivates stolen session) | `heuristics/impossible_travel_rules.py` → `guardrails/rollback.py` |
| **2. Credential Stuffing & Brute-Force Spikes** | High-rate failed authentication attempts across distributed IPs/ASNs targeting user or service endpoints | Proposes `BLOCK_CIDR` / `ENFORCE_STEP_UP_MFA`; normalizes CIDR via `ipaddress.ip_network(..., strict=False)` and blocks `0.0.0.0/0`, RFC1918, and `169.254.0.0/16` | `heuristics/credential_stuffing_rules.py` → `heuristics/blast_radius_rules.py` |
| **3. IAM Privilege Escalation & Stale Service Accounts** | Rapid IAM policy mutations or privilege-discovery API spikes (`> 15 calls/min`) on roles or service accounts | Proposes `QUARANTINE_IAM_ROLE` / `SUSPEND_SERVICE_ACCOUNT`; cross-references `config/identity_catalog.json` to quarantine any `break-glass-admin` / `control-plane-root` target fail-closed | `heuristics/privilege_escalation_rules.py` → `heuristics/catalog.py` |
| **4. Blast-Radius-Safe CIDR & Workload Isolation** | Lateral movement from compromised compute workloads or malicious external `/24`–`/32` IPv4 (`/48`–`/128` IPv6) ranges | Proposes `ISOLATE_WORKLOAD` / `BLOCK_CIDR`; enforces prefix floors (`>= /16` IPv4, `>= /48` IPv6), unwraps IPv4-mapped IPv6, and executes dry-run `SimulationResult` | `guardrails/engine.py` → `guardrails/simulation.py` |

---

## Verified Engineering Scorecard

| Dimension | Verified Metric | Operational Standard / Evidence |
|---|---|---|
| **Automated Test Suite** | **`292 passed`** (`0` failed, `0` skipped) | Across **`15` test suites** in [`tests/`](tests/) (`pytest-timeout = 15s`, `asyncio_mode = "auto"`) |
| **Code Coverage** | **`92.33%`** | Exceeds the institutional `>= 90%` coverage gate (`--cov-fail-under=90` in [`pyproject.toml`](pyproject.toml)) |
| **Source Codebase** | **`46` Python files** | Cleanly decoupled across `models/`, `reasoner/`, `heuristics/`, `guardrails/`, `ledger/`, and `mcp/` |
| **Engineering Phases** | **Phases `0–13` (`R1–R4`) Complete** | Full delivery & post-audit remediation tracked in [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) & [`docs/AUDIT_REMEDIATION_LOG.md`](docs/AUDIT_REMEDIATION_LOG.md) |
| **AI Orchestration** | **Zero heavy framework bloat** | Direct typed SDK/REST calls only (no LangChain, LlamaIndex, crewAI, or AutoGen) |
| **CI/CD Supply Chain** | [GitHub Actions Gate](.github/workflows/ci.yml) | Enforces `ruff`, `mypy --strict`, `pytest`, `pip-audit`, `pip-licenses`, and secret scanning |

---

## Annotated Repository Structure

```text
secops-identity-sentinel/
├── README.md                                  # Principal Architect visual overview & navigation hub
├── GEMINI.md                                  # Master constitutional engineering & security invariants
├── CLAUDE.md                                  # Synchronized Claude Code agent handbook
├── .cursorrules                               # Synchronized Cursor IDE agent rules
├── Enterprise_Blueprint.md                    # Living 13-phase engineering roadmap & verification checklist
├── PROJECT_MAP.md                             # Single-read module & governance index
├── BUILD_PROMPTS.md                           # Phase-by-phase build prompt playbook
├── modular_prompt.md                          # Master modular system prompt registry
├── Blueprint_Debug_Log.md                     # Forensic loophole & incident registry (SEC-LH-001..005)
├── Blueprint_Repo_Baseline_AuditReport.md     # Phase 0.1 baseline audit report
├── Blueprint_Production_Readiness_Report.md   # SRE production readiness sign-off (100/100)
├── init_project.py                            # Enterprise governance bootstrapper CLI
├── pyproject.toml                             # PEP 621 package metadata, ruff, mypy, pytest-cov config
├── requirements.lock                          # Pinned reproducible supply-chain lockfile
├── Dockerfile                                 # Hardened non-root python:3.13-slim container image
├── docker-compose.yml                         # Local development stack
├── docker-compose.prod.yml                    # Hardened 2048MB read-only rootfs production stack
├── .env.example                               # Environment variable template
├── config/
│   └── identity_catalog.json                  # Authoritative role tiers, break-glass & blast-radius catalog
├── samples/
│   └── telemetry_batch.json                   # Multi-event sample telemetry (impossible travel & OAuth)
├── prompts/
│   └── modules/                               # 6 modular domain prompts (auth, guardrails, identity, mcp_runbooks, network, workload)
├── deploy/
│   ├── Dockerfile.serverless                  # Multi-stage serverless container build
│   ├── secops-identity-sentinel-deploy.sh     # Turnkey idempotent host/VM deployment script
│   └── serverless-container.yaml              # Kubernetes / Cloud Run / Container Apps manifest
├── docs/
│   ├── URD.md                                 # User Requirements Document (personas & UC-1..UC-6)
│   ├── PRD.md                                 # Product Requirements Document (FS-1..FS-8)
│   ├── TRD.md                                 # Technical Requirements Document (schemas & math)
│   ├── ARCHITECTURE.md                        # C4 diagrams, sequence flows & WAL MVCC specs
│   ├── EPHEMERAL_LEDGER_ARCHITECTURE.md       # WAL checkpointing & ephemeral volume durability
│   ├── SECURITY_ADVISORY.md                   # Query-key sanitization & multi-node ledger advisory
│   ├── AUDIT_REMEDIATION_LOG.md               # Post-audit remediation & hardening ledger (R1–R5)
│   ├── Cloud_Deployment_Guide.md              # AWS / Azure / Kubernetes production runbooks
│   └── MONITORING_AND_OBSERVABILITY.md        # OpenTelemetry metrics, alerts & Golden Signals
├── src/secops_identity_sentinel/              # 46-file production Python package
│   ├── __init__.py                            # Package version & metadata
│   ├── cli.py                                 # Click CLI entrypoint (audit, serve --transport stdio|sse)
│   ├── config.py                              # Pydantic v2 settings, secrets & memory/payload ceilings
│   ├── compat.py                              # Cross-platform UTF-8 & OS compatibility helpers
│   ├── observability.py                       # OpenTelemetry tracer/metrics & structured JSON logging
│   ├── models/                                # Immutable Pydantic v2 contracts (extra="forbid", frozen=True)
│   │   ├── __init__.py
│   │   ├── actions.py                         # 7-verb ActionType Literal Enum, ExecutionPayload, RemediationAction
│   │   ├── audit.py                           # AuditEvent & AuditEventRecord
│   │   ├── plan.py                            # SignedRemediationPlan, PlanDigest, PlanSignature
│   │   ├── remediation.py                     # RemediationResponse contracts
│   │   └── telemetry.py                       # GeoLocation, IdentityTelemetryEvent, CompactedTelemetryBatch
│   ├── reasoner/                              # 3-Tier AI triage cascade & prompt/memory guards
│   │   ├── __init__.py
│   │   ├── cascade.py                         # MultiModelCascadeRelay (Gemini -> OpenRouter -> Heuristics)
│   │   ├── client.py                          # Primary Gemini 3.8 Flash High client (thinkingBudget=2048)
│   │   ├── openrouter.py                      # Secondary OpenRouter Qwen 2.5 client (<think> tag stripper)
│   │   ├── schema.py                          # clean_gemini_schema() OpenAPI 3.0 -> Protobuf sanitizer
│   │   ├── ingestion.py                       # Bounded reader & <untrusted_telemetry_data> compactor
│   │   ├── memory.py                          # RAMWatchdog (1750MB drop threshold within 2048MB cap)
│   │   ├── retry.py                           # Exponential backoff with full jitter
│   │   ├── tracker.py                         # Token & USD cost circuit breaker
│   │   ├── prompt_compiler.py                 # Modular PromptCompiler with delimiter isolation
│   │   └── prompt_registry.py                 # Prompt loader enforcing Path.is_relative_to()
│   ├── heuristics/                            # Offline deterministic detectors & safety floors
│   │   ├── __init__.py
│   │   ├── engine.py                          # DeterministicHeuristicsEngine orchestrator
│   │   ├── blast_radius_rules.py              # CIDR normalization, IPv4-mapped unwrap & prefix floors
│   │   ├── catalog.py                         # identity_catalog.json loader (CatalogNotFoundError)
│   │   ├── credential_stuffing_rules.py       # Brute-force & distributed ASN spike detector
│   │   ├── impossible_travel_rules.py         # Haversine geo-velocity detector (> 900 km/h)
│   │   └── privilege_escalation_rules.py      # Sliding-window API/IAM discovery spike (> 15 calls/min)
│   ├── guardrails/                            # Fail-closed validation, overwriting & HMAC sealing
│   │   ├── __init__.py
│   │   ├── engine.py                          # GuardrailEngine (allowlist, break-glass, CIDR, overwrite)
│   │   ├── iam_policy.py                      # Deterministic IAM DenyAll boundary policy builder
│   │   ├── rollback.py                        # Deterministic CLI/rollback & ITSM ticket generator
│   │   ├── signing.py                         # Canonical JSON HMAC-SHA256 signer & PlanIdempotencyRegistry
│   │   └── simulation.py                      # Dry-run SimulationResult & SimulatedActionExecution
│   ├── ledger/                                # Concurrency-isolated SQLite WAL & JSONL persistence
│   │   ├── __init__.py
│   │   ├── db.py                              # LedgerDatabase (FileLock writes, lock-free MVCC reads)
│   │   ├── memory.py                          # Thread-safe in-memory ledger for dry-run & tests
│   │   └── audit_logger.py                    # JSONLAuditLogger (50MB daily rotation, 30-day retention)
│   └── mcp/                                   # Dual-transport Model Context Protocol gateway
│       ├── __init__.py
│       ├── auth.py                            # Timing-safe MCP_API_KEY verification (hmac.compare_digest)
│       ├── catalog.py                         # secops:// tools, prompts & resources registry
│       ├── filters.py                         # SensitiveQueryParamFilter (?apiKey=*** masking)
│       ├── protocol.py                        # JSON-RPC 2.0 schemas & -32600/-32602 error contracts
│       ├── sse.py                             # FastAPI /v1/sse, /v1/messages, /v1/health & 10MB body guard
│       └── stdio.py                           # Line-delimited stdio JSON-RPC 2.0 loop (10MB frame cap)
└── tests/                                     # 15 pytest suites (292 passed, 92.33% coverage)
    ├── __init__.py
    ├── test_backward_compatibility.py
    ├── test_blast_radius.py
    ├── test_deployment_blueprints.py
    ├── test_guardrails.py
    ├── test_guardrails_phase4.py
    ├── test_heuristics.py
    ├── test_ingestion_and_ram.py
    ├── test_ledger.py
    ├── test_mcp.py
    ├── test_observability.py
    ├── test_package_structure.py
    ├── test_phase9_hardening.py
    ├── test_phase12_adversarial.py
    ├── test_prompt_registry.py
    └── test_reasoner.py
```

---

## System Architecture Flow & Visual Walkthrough (`1a.–1f.`)

### `1a.` End-to-End System Architecture Flow (`0.–6.`)

```mermaid
flowchart LR
    N0["0. Telemetry Ingress<br/>(CLI / MCP stdio / FastAPI SSE 10MB Guard)"]
    N1["1. T001 IdentityTelemetryEvent & PromptCompiler<br/>(&lt;untrusted_telemetry_data&gt; Sandbox)"]
    N2["2. T002 MultiModelCascadeRelay<br/>(Gemini -&gt; OpenRouter -&gt; DeterministicHeuristicsEngine + RAMWatchdog)"]
    N3["3. T003 GuardrailEngine<br/>(ActionType Enum, Break-Glass Catalog, CIDR Floor &amp; Overwrite)"]
    N4["4. T004 Canonical HMAC-SHA256 Signing<br/>(&lt;= 300s TTL + plan_id Idempotency)"]
    N5["5. T005 Dry-Run SimulationResult<br/>(SIMULATED / QUARANTINED / BLOCKED)"]
    N6["6. T006 SQLite WAL LedgerDatabase (FileLock)<br/>&amp; Daily JSONLAuditLogger"]

    N0 --> N1 --> N2 --> N3 --> N4 --> N5 --> N6
```

---

### `1b.` Pipeline Task Summary Table (`T001`–`T006`)

| Task ID | Pipeline Stage | Exact Modules (`src/secops_identity_sentinel/`) | Execution Mode | Primary Security Invariant Enforced |
|---|---|---|---|---|
| **T001** | Telemetry Ingestion & Prompt Sandboxing | `models/telemetry.py`, `reasoner/ingestion.py`, `reasoner/prompt_compiler.py`, `mcp/sse.py`, `mcp/stdio.py` | Sync / Async | 10MB dual-layer body cap; XML breakout stripping; `<untrusted_telemetry_data>` isolation |
| **T002** | 3-Tier AI Cascade & RAM Watchdog | `reasoner/cascade.py`, `reasoner/client.py`, `reasoner/openrouter.py`, `reasoner/memory.py`, `heuristics/engine.py` | Sync / Async | Total exception cascade; `1750MB` RAM watchdog; `clean_gemini_schema()` Protobuf safety |
| **T003** | Deterministic Guardrail & Overwrite Gate | `guardrails/engine.py`, `guardrails/rollback.py`, `guardrails/iam_policy.py`, `heuristics/catalog.py`, `heuristics/blast_radius_rules.py` | Deterministic Sync | Closed 7-verb `ActionType` allowlist; break-glass protection; unconditional payload overwrite |
| **T004** | Cryptographic Sealing & Idempotency | `guardrails/signing.py`, `models/plan.py` | Deterministic Sync | Canonical JSON (`sort_keys=True, separators=(',', ':')`); HMAC-SHA256; `<= 300s` TTL; `plan_id` dedup |
| **T005** | Dry-Run Containment Simulation | `guardrails/simulation.py` | Deterministic Sync | Zero live cloud mutations; emits `SIMULATED`, `QUARANTINED`, or `BLOCKED` status |
| **T006** | Audit Ledger & JSONL Persistence | `ledger/db.py`, `ledger/audit_logger.py`, `models/audit.py` | `asyncio.to_thread` Write / MVCC Read | Per-op `filelock.FileLock` on writes only; lock-free SQLite WAL `SELECT`s; 50MB JSONL rotation |

---

### `1c.` Main Orchestration Walkthrough + Live Screen-Share Guide

When a telemetry batch enters via CLI (`secops-identity-sentinel audit`), `stdio` JSON-RPC (`mcp/stdio.py`), or FastAPI SSE (`mcp/sse.py`), `MultiModelCascadeRelay.evaluate()` (`reasoner/cascade.py`) first checks `RAMWatchdog` (`1750MB` ceiling) and `UsageTracker` cost limits before invoking **Tier 1** (`Gemini 3.8 Flash High` with `thinkingBudget=2048` and `clean_gemini_schema`). Any timeout, HTTP `429/503`, schema error, or empty response cascades seamlessly to **Tier 2** (`OpenRouter` Qwen 2.5 with `<think>` stripping), and any secondary failure cascades to **Tier 3** (`DeterministicHeuristicsEngine`), guaranteeing 100% offline evaluation uptime.

The resulting `RemediationResponse` is passed to `GuardrailEngine.build_remediation_plan()` (`guardrails/engine.py`), which validates every proposed action against the 7-verb `ActionType` allowlist, cross-references `config/identity_catalog.json` for break-glass identities, enforces canonical CIDR prefix floors (`>= /16` IPv4, `>= /48` IPv6, banning `0.0.0.0/0`, RFC1918, and IMDS `169.254.0.0/16`), and unconditionally overwrites `iam_policy`, `cli_command`, and `rollback`. Finally, `sign_remediation_plan()` (`guardrails/signing.py`) seals the plan with HMAC-SHA256, `simulate_remediation_plan()` (`guardrails/simulation.py`) produces a `SimulationResult`, and `LedgerDatabase` + `JSONLAuditLogger` persist the immutable audit record.

**4-Bullet Live Screen-Share Guide:**
- **1. Cascade & Watchdog (`src/secops_identity_sentinel/reasoner/cascade.py`):** Show `MultiModelCascadeRelay.evaluate()` handling `PRIMARY` → `SECONDARY` → `TERTIARY` fallback with OpenTelemetry spans and `RAMWatchdog` pre-flight checks.
- **2. Zero-Hallucination Overwrite (`src/secops_identity_sentinel/guardrails/engine.py`):** Show `GuardrailEngine` rejecting unallowlisted verbs, protecting `break-glass-admin`, and calling `rollback.py` / `iam_policy.py` to overwrite all execution payloads.
- **3. Canonical Signing & Anti-Replay (`src/secops_identity_sentinel/guardrails/signing.py`):** Show `canonical_serialize()`, `hmac.compare_digest()` verification, `<= 300s` TTL (`expires_at`), and `PlanIdempotencyRegistry`.
- **4. Lock-Free MVCC Reads & FileLock Writes (`src/secops_identity_sentinel/ledger/db.py`):** Show `PRAGMA journal_mode=WAL`, per-operation `FileLock` on writes, and lock-free `SELECT` queries.

---

### `1d.` Containment & Simulation Lifecycle State Machine (`stateDiagram-v2`, `0.–8.`)

```mermaid
stateDiagram-v2
    [*] --> Ingress: 0. Telemetry Batch Received (CLI / stdio / SSE)
    Ingress --> TriageCascade: 1. Sanitize & Wrap in &lt;untrusted_telemetry_data&gt;

    state TriageCascade {
        [*] --> PRIMARY: 2. Attempt Gemini 3.8 Flash High
        PRIMARY --> SECONDARY: 3. Timeout / 429 / Parse Error -&gt; OpenRouter
        SECONDARY --> TERTIARY: 4. Error / RAM Watchdog -&gt; DeterministicHeuristicsEngine
    }

    TriageCascade --> GuardrailGate: 5. Proposed Actions &amp; Risk Score (1-5)
    GuardrailGate --> QUARANTINED: 6a. Invalid Enum / Break-Glass / Broad CIDR / Missing Rollback
    GuardrailGate --> SIGNED: 6b. Deterministic Overwrite + HMAC-SHA256 (&lt;= 300s TTL)

    SIGNED --> SIMULATED: 7a. simulate_remediation_plan() -&gt; Cleared Dry-Run
    QUARANTINED --> BLOCKED: 7b. simulate_remediation_plan() -&gt; Halted Fail-Closed
    SIGNED --> INVALID: 7c. Expired TTL / Replay / Bad Signature

    SIMULATED --> Persisted: 8. Record AuditEvent (SQLite WAL + JSONL)
    BLOCKED --> Persisted: 8. Record AuditEvent (SQLite WAL + JSONL)
    INVALID --> Persisted: 8. Record AuditEvent (SQLite WAL + JSONL)
    Persisted --> [*]
```

---

### `1e.` End-to-End Sequence Diagram (`sequenceDiagram`, `0.–9.`)

```mermaid
sequenceDiagram
    participant Caller as Caller (CLI / MCP stdio / SSE)
    participant Cascade as MultiModelCascadeRelay
    participant Heuristics as DeterministicHeuristicsEngine &amp; IdentityCatalog
    participant Guardrail as GuardrailEngine
    participant Signer as Signing &amp; Idempotency Registry
    participant Ledger as LedgerDatabase &amp; JSONLAuditLogger

    Caller->>Cascade: 0. evaluate(raw_telemetry) after 10MB body &amp; auth check
    Cascade->>Cascade: 1. Check RAMWatchdog (&lt; 1750MB) &amp; UsageTracker budget
    Cascade->>Cascade: 2. Tier 1 Gemini 3.8 Flash High -&gt; Tier 2 OpenRouter (on error)
    Cascade->>Heuristics: 3. Tier 3 fallback / CatalogNotFoundError safety check
    Heuristics-->>Cascade: 4. Proposed ActionType verbs &amp; Safety Risk (1-5)
    Cascade-->>Guardrail: 5. RemediationResponse + execution_tier
    Guardrail->>Guardrail: 6. Validate ActionType, Break-Glass, CIDR floor &amp; overwrite payloads
    Guardrail->>Signer: 7. sign_remediation_plan() (canonical JSON + HMAC-SHA256 + 300s TTL)
    Signer-->>Caller: 8. SignedRemediationPlan + SimulationResult (SIMULATED / QUARANTINED)
    Caller->>Ledger: 9. Persist AuditEvent (FileLock write via asyncio.to_thread + JSONL)
```

---

### `1f.` Adaptive Color-Coded 4-Tier SecOps Containment & Quarantine Graph (`flowchart TD`, `0.–7.`)

```mermaid
flowchart TD
    S0["0. GuardrailEngine.build_remediation_plan() + IdentityCatalog Check"]
    S1{"1. Enum, Identifier, Break-Glass &amp; CIDR Safety Gate"}

    T1["2. Tier 1 — Risk 1–2 Low/Reversible Containment<br/>ENFORCE_STEP_UP_MFA | SUSPEND_SERVICE_ACCOUNT | ISOLATE_WORKLOAD<br/>(Valid Target + Deterministic CLI Rollback)"]
    T2["3. Tier 2 — Risk 3–5 Mitigated Boundary Containment<br/>QUARANTINE_IAM_ROLE (Strict ARN) | BLOCK_CIDR (IPv4 &gt;= /16, IPv6 &gt;= /48)<br/>(Non-IMDS / Non-RFC1918 + Verified Rollback)"]
    T3["4. Tier 3 — Human-Gated ITSM Credential Containment<br/>REVOKE_SESSION | ROTATE_API_KEY<br/>(Mandatory ITSM Ticket Rollback — Never Auto-Reactivated)"]
    T4["5. Tier 4 — Fail-Closed Quarantine (quarantined=True)<br/>PROTECTED_BREAK_GLASS_IDENTITY | PROTECTED_INFRASTRUCTURE_SUBNET<br/>INVALID_ACTION_ENUM_TYPE | INVALID_RESOURCE_IDENTIFIER<br/>MISSING_MANDATORY_ROLLBACK | CatalogNotFoundError / Bad Signature"]

    S6["6. Canonical HMAC-SHA256 Signer (&lt;= 300s TTL) + SimulationResult"]
    S7["7. Immutable AuditEvent -&gt; SQLite WAL (FileLock) + Daily JSONL"]

    S0 --> S1
    S1 -->|"Risk 1-2 Reversible"| T1
    S1 -->|"Risk 3-5 Mitigated Boundary"| T2
    S1 -->|"Credential / Session Action"| T3
    S1 -->|"Safety Violation / Unknown"| T4

    T1 --> S6
    T2 --> S6
    T3 --> S6
    T4 --> S6
    S6 --> S7

    classDef tier1 fill:#1b5e20,stroke:#0d3b10,color:#ffffff,stroke-width:2px
    classDef tier2 fill:#0d47a1,stroke:#072a60,color:#ffffff,stroke-width:2px
    classDef tier3 fill:#e65100,stroke:#8f3200,color:#ffffff,stroke-width:2px
    classDef tier4 fill:#b71c1c,stroke:#6e0e0e,color:#ffffff,stroke-width:2px

    class T1 tier1
    class T2 tier2
    class T3 tier3
    class T4 tier4
```

**Tier Legend:**
- **Emerald Green (`#1b5e20`):** Tier 1 — Risk 1–2 low/reversible containment (`quarantined=False`, deterministic CLI rollback).
- **Deep Blue (`#0d47a1`):** Tier 2 — Risk 3–5 mitigated boundary containment (`quarantined=False`, strict ARN/CIDR floors + verified rollback).
- **Amber/Orange (`#e65100`):** Tier 3 — Human-gated ITSM credential/session containment (`REVOKE_SESSION`, `ROTATE_API_KEY`, ITSM ticket rollback only).
- **Alert Red (`#b71c1c`):** Tier 4 — Fail-closed quarantine (`quarantined=True`, zero execution).

---

## Verified Technology Stack & Tooling Inventory

All Python dependencies below are verified directly against [`pyproject.toml`](pyproject.toml):

| Category | Verified Package (`pyproject.toml`) | Version Constraint | Architectural Role |
|---|---|---|---|
| **Data Contracts & Config** | `pydantic`, `pydantic-settings` | `>=2.10.0`, `>=2.7.0` | Immutable `ConfigDict(extra="forbid", frozen=True)` schemas & env bindings |
| **HTTP & SSE Gateway** | `fastapi`, `uvicorn[standard]` | `>=0.115.0`, `>=0.34.0` | Non-blocking `/v1/sse`, `/v1/messages`, `/v1/health` endpoints & ASGI runtime |
| **Async HTTP Client** | `httpx` | `>=0.28.0` | Direct typed REST calls to Gemini 3.8 Flash High & OpenRouter (zero framework bloat) |
| **CLI Entrypoint** | `click` | `>=8.1.0` | `secops-identity-sentinel` CLI (`audit`, `serve --transport stdio\|sse`) |
| **Concurrency Mutex** | `filelock` | `>=3.16.0` | Cross-platform write-only mutex for SQLite WAL & JSONL rotation |
| **Observability** | `opentelemetry-api`, `opentelemetry-sdk` | `>=1.29.0` | Distributed tracing spans, cascade telemetry & metrics |
| **Dev & Quality Gates** | `pytest`, `pytest-asyncio`, `pytest-cov`, `pytest-timeout`, `ruff`, `mypy`, `pip-audit`, `pip-licenses` | See `[project.optional-dependencies]` | `>= 90%` coverage gate, `15s` deadlock timeout, strict typing & supply-chain audits |

> [!NOTE]
> **External Infrastructure & Future-Scaling Options (Not `pyproject.toml` Dependencies):**
> `Litestream` (SQLite WAL continuous replication sidecar), `Prometheus` (metrics scraping), and `PostgreSQL` / `Redis` (multi-replica horizontal scaling path) are external infrastructure or optional future-scaling components documented in [`docs/Cloud_Deployment_Guide.md`](docs/Cloud_Deployment_Guide.md) and [`docs/MONITORING_AND_OBSERVABILITY.md`](docs/MONITORING_AND_OBSERVABILITY.md). They are **not** installed or listed as Python dependencies in `pyproject.toml`.

---

## Quickstart & CLI Examples

### 1. Environment Setup (Python 3.13+)
```bash
git clone https://github.com/jayzamindar/secops-identity-sentinel.git
cd secops-identity-sentinel
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

### 2. Verification & Code Quality Suite
```bash
python -m pytest -v --cov=src/secops_identity_sentinel --cov-report=term-missing
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/
```

### 3. CLI Subcommands (`secops-identity-sentinel`)
```bash
# Check installed version
secops-identity-sentinel --version

# Run offline deterministic audit against the sample telemetry batch
secops-identity-sentinel audit --telemetry-file samples/telemetry_batch.json --offline --format table

# Launch MCP standard I/O server for local desktop IDE/CLI agents
secops-identity-sentinel serve --transport stdio

# Launch authenticated MCP Server-Sent Events (SSE) daemon
secops-identity-sentinel serve --transport sse --host 127.0.0.1 --port 8080
```

---

## Model Context Protocol (`secops://`) Capabilities

`secops-identity-sentinel` registers standardized tools, prompts, and resources under the `secops://` protocol URI prefix:
- **Tools:** `secops://tools/triage_security_incident`, `secops://tools/generate_containment_plan`, `secops://tools/get_incident_audit_summary`, `secops://tools/lookup_identity_blast_radius`
- **Prompts:** `secops://prompts/sentinel_incident_triage_runbook`, `secops://prompts/containment_rollback_procedure`
- **Resources:** `secops://audit/ledger`, `secops://policies/risk-matrix`, `secops://config/identity-catalog`, `secops://runbooks/incident-triage`

---

## Security Invariants & Compliance Standards

| Invariant Category | Constitutional Standard | Enforcement Mechanism | Verification Reference |
|---|---|---|---|
| **Action Allowlist** | Closed 7-verb `ActionType` allowlist | Fail-closed `INVALID_ACTION_ENUM_TYPE` quarantine | [`GEMINI.md`](GEMINI.md) Section 3.1 |
| **Zero Hallucination** | LLM command synthesis strictly banned | Unconditional deterministic template overwriting | [`GEMINI.md`](GEMINI.md) Section 3.2 |
| **Break-Glass Shield** | Emergency roles immune to automated lockout | Case-insensitive & catalog-backed verification | [`GEMINI.md`](GEMINI.md) Section 3.8 |
| **CIDR Blast Radius** | Prefix `>= /16` (IPv4) / `>= /48` (IPv6) | Canonical normalization; RFC1918 & IMDS block ban | [`GEMINI.md`](GEMINI.md) Section 3.8 |
| **Credential Rollback** | Revoked credentials cannot auto-reinstate | Deterministic human-gated ITSM security tickets | [`GEMINI.md`](GEMINI.md) Section 3.2 |
| **Anti-Replay Defense** | Monotonic nonce & strict 300s TTL | Canonical JSON HMAC-SHA256 signing (`plan_id`) | [`GEMINI.md`](GEMINI.md) Section 3.3 |
| **DoS Body Defense** | 10MB payload ceiling (`10,485,760 bytes`) | Fast-path header inspection + chunked byte counter | [`GEMINI.md`](GEMINI.md) Section 3.4 |
| **Timing-Safe Auth** | Zero side-channel timing leakage on keys | Constant-time `hmac.compare_digest()` | [`GEMINI.md`](GEMINI.md) Section 3.4 |
| **Log Sanitization** | Zero secrets in access logs | `SensitiveQueryParamFilter` (`?apiKey=***`) | [`GEMINI.md`](GEMINI.md) Section 3.4 |
| **Lock-Free Reads** | Readers never block writers / zero bloat | SQLite WAL mode with MVCC read bypass | [`GEMINI.md`](GEMINI.md) Section 3.6 |
| **Memory Ceiling** | 2048MB container ceiling; 1750MB watchdog | In-flight reasoning drop & cascade to Tier 3 | [`GEMINI.md`](GEMINI.md) Section 2 |
| **Cross-Platform I/O** | Complete portability across OS runtimes | Explicit `encoding="utf-8"` on all file I/O | [`GEMINI.md`](GEMINI.md) Section 1 |

---

## Hyperlinked Master Navigation Hub

| Document Category | Document Path | Operational Purpose & Key Contents | Status |
|---|---|---|---|
| **Governance Law** | [`GEMINI.md`](GEMINI.md) | Universal enterprise master handbook; constitutional coding standards & zero-trust invariants. | **FROZEN** |
| **Claude Handbook** | [`CLAUDE.md`](CLAUDE.md) | Synchronized governance & architecture rules for Claude Code agents. | **FROZEN** |
| **Cursor Rules** | [`.cursorrules`](.cursorrules) | Synchronized governance & architecture rules for Cursor IDE agents. | **FROZEN** |
| **Prompt Registry** | [`modular_prompt.md`](modular_prompt.md) | Centralized modular system directives and domain prompt registry. | **FROZEN** |
| **Engineering Plan** | [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) | Living 13-phase engineering roadmap and production task checklist (Phases 0–13). | **ACTIVE** |
| **Architecture Map** | [`PROJECT_MAP.md`](PROJECT_MAP.md) | High-density architectural index mapping every directory, module, and document. | **ACTIVE** |
| **Build Playbook** | [`BUILD_PROMPTS.md`](BUILD_PROMPTS.md) | Deterministic phase-by-phase engineering build prompt playbook (Phases 1–13). | **ACTIVE** |
| **Architect Cheatsheet** | [`CHEATSHEET.md`](CHEATSHEET.md) | 45-second screen-share hook, symbol table, trade-offs & 12 Architect/SecOps Q&As. | **ACTIVE** |
| **Manual Testing Guide** | [`docs/MANUAL_TESTING_GUIDE.md`](docs/MANUAL_TESTING_GUIDE.md) | Copy-pasteable PowerShell & Bash CLI/SSE/guardrail verification runbook. | **ACTIVE** |
| **Incident Ledger** | [`Blueprint_Debug_Log.md`](Blueprint_Debug_Log.md) | Immutable incident ledger and SecOps loophole registry (`SEC-LH-001`–`SEC-LH-005`). | **ACTIVE** |
| **Bootstrap Tool** | [`init_project.py`](init_project.py) | Standalone CLI scaffolding script for enterprise governance configuration. | **READY** |
| **User Requirements** | [`docs/URD.md`](docs/URD.md) | User personas (SOC, IAM, SRE, MCP), operational boundaries & journeys (`UC-1`–`UC-6`). | **FROZEN** |
| **Product Specs** | [`docs/PRD.md`](docs/PRD.md) | Product vision, threat scenarios, functional specifications (`FS-1`–`FS-8`) & NFRs. | **FROZEN** |
| **Technical Specs** | [`docs/TRD.md`](docs/TRD.md) | Strict Pydantic v2 schemas, Haversine formulas, token velocity & WAL pragmas. | **FROZEN** |
| **System Architecture** | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | C4 architecture diagrams, sequence flows, SQLite MVCC read-bypass & trust perimeters. | **FROZEN** |
| **Ephemeral Ledger** | [`docs/EPHEMERAL_LEDGER_ARCHITECTURE.md`](docs/EPHEMERAL_LEDGER_ARCHITECTURE.md) | Concurrency isolation, non-blocking MVCC read paths & 50MB WAL checkpoints. | **FROZEN** |
| **Security Advisory** | [`docs/SECURITY_ADVISORY.md`](docs/SECURITY_ADVISORY.md) | Operational advisory addressing query-parameter API key masking & ledger durability. | **FROZEN** |
| **Cloud Deployment** | [`docs/Cloud_Deployment_Guide.md`](docs/Cloud_Deployment_Guide.md) | Enterprise Cloud deployment runbook (ECS, EKS, Container Apps, AKS, Knative). | **FROZEN** |
| **Observability** | [`docs/MONITORING_AND_OBSERVABILITY.md`](docs/MONITORING_AND_OBSERVABILITY.md) | Operational telemetry, OpenTelemetry metrics, Prometheus alerts & Golden Signals. | **FROZEN** |
| **Container Image** | [`Dockerfile`](Dockerfile) | Hardened non-root `python:3.13-slim` container build (`UID 10001`). | **ACTIVE** |
| **Turnkey Deploy Script** | [`deploy/secops-identity-sentinel-deploy.sh`](deploy/secops-identity-sentinel-deploy.sh) | Idempotent bash automation verifying production secrets and starting containers. | **ACTIVE** |
| **Serverless Manifest** | [`deploy/serverless-container.yaml`](deploy/serverless-container.yaml) | Production Kubernetes / Cloud Run / Container Apps deployment manifest. | **ACTIVE** |
| **Serverless Dockerfile** | [`deploy/Dockerfile.serverless`](deploy/Dockerfile.serverless) | Multi-stage serverless container Dockerfile. | **ACTIVE** |
| **Production Compose** | [`docker-compose.prod.yml`](docker-compose.prod.yml) | Hardened 2048MB container stack with read-only rootfs and health checks. | **ACTIVE** |
| **Local Compose** | [`docker-compose.yml`](docker-compose.yml) | Local development Docker Compose stack. | **ACTIVE** |
| **Baseline Audit** | [`Blueprint_Repo_Baseline_AuditReport.md`](Blueprint_Repo_Baseline_AuditReport.md) | Phase 0.1 forensic baseline evaluation across 10 enterprise dimensions. | **FROZEN** |
| **Production SRE** | [`Blueprint_Production_Readiness_Report.md`](Blueprint_Production_Readiness_Report.md) | SRE production readiness sign-off across 8 operational pillars (100/100). | **FROZEN** |
| **Remediation Log** | [`docs/AUDIT_REMEDIATION_LOG.md`](docs/AUDIT_REMEDIATION_LOG.md) | Post-audit remediation ledger documenting all R1–R5 security & reliability fixes. | **COMPLETE** |
| **Adversarial Audit** | [`tests/test_phase12_adversarial.py`](tests/test_phase12_adversarial.py) | Phase 12 cross-model red-team regression suite verifying 12 adversarial exploits. | **ACTIVE** |
| **Identity Catalog** | [`config/identity_catalog.json`](config/identity_catalog.json) | Authoritative enterprise identity catalog defining role tiers & blast-radius rules. | **ACTIVE** |
| **Sample Telemetry** | [`samples/telemetry_batch.json`](samples/telemetry_batch.json) | Reference multi-event identity telemetry batch for impossible-travel & OAuth tests. | **ACTIVE** |

---

## Architectural Boundaries & Production Scaling Path

1. **Single-Replica State Model (Horizontal Scaling Path):** `PlanIdempotencyRegistry` (`guardrails/signing.py`), `UsageTracker` (`reasoner/tracker.py`), and SSE `session_queues` (`mcp/sse.py`) are process-local in-memory stores, and `LedgerDatabase` (`ledger/db.py`) uses SQLite WAL. Deploy **1 replica (`replicas: 1`, 1 Uvicorn worker)** backed by a dedicated block volume (EBS / Azure Disk / local PVC), or migrate those stores to **PostgreSQL + Redis** before scaling horizontally across multiple pods.
2. **Advisory / Plan-Generation Scope:** `secops-identity-sentinel` triages incidents, deterministically overwrites execution payloads, cryptographically signs `SignedRemediationPlan` objects, and runs dry-run simulations (`simulate_remediation_plan`). It does not execute live AWS/GCP/IdP API mutations directly, making it safe for human-in-the-loop approval or downstream SOAR webhook integration.
3. **Live Model Endpoint Smoke Test:** Automated CI/CD verification mocks external LLM HTTP boundaries (`httpx.MockTransport`) for deterministic, zero-cost regression gates (`292 passed`, `92.33%` coverage). Before enabling Tier 1/Tier 2 in production, run one live smoke test with real `GEMINI_API_KEY` and `OPENROUTER_API_KEY` credentials to confirm target model IDs return HTTP 200.
4. **TLS Termination & Secrets Injection:** Uvicorn serves plain HTTP on `:8080`. Always deploy behind a **TLS-terminating ingress or reverse proxy** (ALB, Nginx, Cloud Run) and inject `PLAN_SIGNING_SECRET`, `SECOPS_IDENTITY_SENTINEL_WEBHOOK_SECRET`, and `MCP_API_KEY` from a managed secrets store.

---
*Autonomous SecOps & Identity Sentinel — Enterprise Cybersecurity Architecture.*
