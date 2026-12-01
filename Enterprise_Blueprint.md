# Master Production Elevation Blueprint & Engineering Plan (`Enterprise_Blueprint.md`)

> **Consolidated Architecture & Backlog Notice:** This document serves as the unified **Master Production Elevation Blueprint**, **Living Engineering Plan**, and **Active Build Backlog** for `secops-identity-sentinel` (consolidating and replacing `PLAN.md`). All architectural milestones, task checklists, security invariants, and verification runbooks are maintained solely within this blueprint.

**Project:** Secops Identity Sentinel (`secops-identity-sentinel`)  
**Lead Architect:** Principal Senior AI Systems Architect, Lead SRE & Staff Security Engineer  
**Status:** Living Engineering Plan & Active Build Backlog (Unified Roadmap)  
**Target Standard:** Tier-1 Enterprise Production Grade  
**Runtime:** Python 3.13+ (PEP 517/621, Pydantic v2, FastAPI, SQLite WAL, Click CLI)  

---

## 1. Architectural Tenets & Definition of Done (DoD)

Every phase in this blueprint must satisfy the following **Definition of Done (DoD)** before its tasks can be marked complete:

1. **AI Framework Architecture & Governance Standard:** Strictly forbid heavy AI orchestrator frameworks (LangChain, LlamaIndex, crewAI, AutoGen). All agent reasoning, tool calling, and workflow dispatching must be executed via direct, typed SDK/REST calls. Core reasoning, routing, and tool dispatch must use typed data contracts with native JSON Schema constrained decoding (`responseSchema` with OpenAPI 3.0 sanitization). Enforce a strict **10MB incoming body-size ceiling** returning HTTP 413 Payload Too Large / JSON-RPC error on breach to protect container heap memory within 2048MB.
2. **Deterministic Schema Compliance, Action Enums & Zero Hallucination (Code & Documentation):** 100% of inter-module data structures, telemetry inputs, execution payloads, and documentation references (`docs/*.md`, `README.md`) must be governed by strict zero-hallucination standards and Pydantic v2 models (`ConfigDict(extra="forbid", frozen=True)`). Proposed remediation actions must strictly map to the `ActionType` Enum (`REVOKE_SESSION`, `QUARANTINE_IAM_ROLE`, `BLOCK_CIDR`, `ROTATE_API_KEY`, `SUSPEND_SERVICE_ACCOUNT`, `ENFORCE_STEP_UP_MFA`, `ISOLATE_WORKLOAD`). Unconditionally reject and quarantine (`quarantined=True`, `quarantine_reason="INVALID_ACTION_ENUM_TYPE"`) any action outside this allowlist. Deterministically overwrite any LLM-synthesized AWS IAM policies and CLI execution strings using Python templates.
3. **Calibrated Safety Enforcement & Quarantine Pattern:** Every action proposed by the system must be scored on a 1–5 Safety Risk scale. Any action with Safety Risk Score $\ge 3$ lacking explicit, validated automated mitigations and deterministic rollback procedures must be quarantined (`quarantined=True`, `quarantine_reason="MISSING_MANDATORY_ROLLBACK"`) rather than executed or silently backfilled with generic templates.
4. **Resilient Multi-Path Uptime, RAM Safeguards & Catalog Fallback:** Achieve 100% evaluation availability via a three-tier cascade: Primary Gemini 3.8 Flash High (with dynamic `thinkingBudget`, capped at 8192 output tokens per request) $\to$ Secondary OpenRouter/OpenAI-compatible fallback (with `<think>` tag stripping) $\to$ Tertiary Deterministic SRE Heuristic Engine (100% offline availability). If active reasoning buffers approach the 2048MB RAM ceiling, proactively drop the active reasoning round and fall back to Secondary or Tertiary engines. If `config/identity_catalog.json` is missing or corrupted, immediately raise `CatalogNotFoundError` and route execution to the Tertiary engine—forbidding silent containment defaults.
5. **Cryptographic Payload Integrity & Strict Canonical Serialization:** All remediation plans must be cryptographically sealed with a full-payload HMAC-SHA256 signature (`plan_signature`) over canonical JSON generated strictly via `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`. Generic, un-sorted, or non-deterministic serialization methods are strictly prohibited. Authentication endpoints must use constant-time matching (`hmac.compare_digest()`) and fail closed in production when secrets are unconfigured.
6. **Cloud-Native Deployment Portability & Memory Ceiling:** The system must run within a single non-root Docker container consuming $< 75\text{ MB}$ disk footprint and $< 2048\text{ MB}$ RAM, fully deployable on Standard Enterprise Cloud (AWS / Azure / Kubernetes). Payloads $> 10\text{ MB}$ are rejected before body buffering.
7. **Continuous Observability & SQLite WAL Lock Isolation:** All operations must be traceable via OpenTelemetry spans, recorded in an append-only, thread-safe SQLite WAL ledger, and monitored across the Four Golden Signals. Cross-platform `filelock.FileLock` operations must strictly wrap WRITE mutations only; all READ queries must completely bypass `filelock` and rely on SQLite native MVCC to eliminate writer starvation and WAL bloat.
8. **Modular Piece-by-Piece CI/CD Gating, Prompt Registry & Session Handover:** Every module must be built using SOLID industry best practices and pass local + GitHub Actions CI/CD verification gates before advancing to the next checklist item. During Phase 0 and Phase 1 (before application source code is generated under `src/`), static validation syntax analysis runs exclusively on Markdown hyperlinked integrity, schema validation files, and configuration syntax, preventing empty directory tool errors. All modular prompts must be saved in `modular_prompt.md`. Every session must begin with the **4-Line Pre-Flight Invariant Echo** and conclude with the **5-line Session Handover Block**, the **5-Part Fresh-Session Handoff Prompt**, and an updated **FinOps Token & Cost Ledger** in `docs/AUDIT_REMEDIATION_LOG.md`.
9. **Anti-Test-Cheating, Verifiable Proof & Anti-Looping Circuit Breaker:** Zero test tampering permitted (no test deletions, weakened assertions, skipped tests, lowered coverage gates, or self-mocking of internal guardrails). Every task completion must provide verbatim terminal output from `pytest` showing pass counts and $\ge 90\%$ coverage. If any verification or build command fails 3 consecutive times on the same module/error, the agent must immediately halt, log the incident in `Blueprint_Debug_Log.md`, and escalate to the human engineer.
10. **Cross-Platform UTF-8 I/O & LLM Cost Circuit Breakers:** All file read/write operations must explicitly declare `encoding="utf-8"` across all platforms. Ingestion file reads must be bounded by byte/line caps (max 800 lines / 46KB). Active LLM usage is constrained by session token (`MAX_SESSION_TOKEN_BUDGET=500_000`) and cost (`DAILY_API_COST_LIMIT_USD=10.00`) circuit breakers that fail-safe route to Tertiary heuristics upon breach.

---

## 2. Phase-by-Phase Production Checklist

### Phase 0: [UNIVERSAL CORE] Requirements, Architecture & Navigation Hub
*Goal: Establish institutional-grade specifications, hyperlinked documentation navigation, and audit baselines before executing codebase changes.*

- [x] **0.0 Phase -1: Hard-Gated Interactive Architect PLAN Mode & Domain Bootstrapper (Mandatory First Action):** Enter Interactive Architect PLAN Mode before creating `src/` or `tests/`, bootstrap the 5 foundational governance artifacts (`GEMINI.md`/`CLAUDE.md`/`.cursorrules`, `Enterprise_Blueprint.md`, `PROJECT_MAP.md`, `modular_prompt.md`, and `docs/URD.md`–`ARCHITECTURE.md`), and enforce the explicit `"APPROVED"` stop gate.
- [x] **0.1 Forensic Baseline Audit:** Author `Blueprint_Repo_Baseline_AuditReport.md` evaluating the repository across 10 enterprise dimensions with letter grades and technical debt backlog.
- [x] **0.2 Product Requirements Document:** Author `docs/PRD.md` detailing product vision, personas, functional capabilities (FS-1 to FS-8), edge cases, and KPIs.
- [x] **0.3 Technical Requirements Document:** Author `docs/TRD.md` specifying JSON-RPC 2.0 contracts, mathematical risk scoring and velocity formulas, Gemini thinking budget payload specs, 10MB payload ceiling, 8192 output token cap, and NFRs.
- [x] **0.4 Harmonize User Requirements:** Author/update `docs/URD.md` aligning multi-model fallback, dual MCP transports, and persona workflows.
- [x] **0.5 Harmonize System Architecture:** Author/update `docs/ARCHITECTURE.md` with revised C4 container diagrams, sequence flows, SQLite MVCC read-bypass architecture, and decoupled subsystem boundaries.
- [x] **0.6 Master Production Backlog:** Maintain `Enterprise_Blueprint.md` as the living engineering roadmap and task checklist.
- [x] **0.7 Centralized README Navigation Hub, Executive Cheatsheet & Manual Runbook:** Overhaul root `README.md` (`README_TEMPLATE.md` `v1.3.1` standard: plain-English **"What This Project Does & Why It Matters"** + Enterprise Use Cases table, Annotated Repository Structure, sequential `1a.–1f.` Mermaid diagrams with Traffic-Light Semantic Color-Harmony Guardrail, and verified `pyproject.toml` dependency inventory) separating core architectural specifications from blueprint audit logs, and maintain `CHEATSHEET.md` (screen-share hook, module/symbol table, trade-off defenses, and 12 Principal AI Architect & SecOps Q&As):
  - **Core Specifications (`docs/`):**
    - `docs/URD.md`
    - `docs/PRD.md`
    - `docs/TRD.md`
    - `docs/ARCHITECTURE.md`
    - `docs/Cloud_Deployment_Guide.md`
    - `docs/MONITORING_AND_OBSERVABILITY.md`
    - `docs/MANUAL_TESTING_GUIDE.md`
  - **Blueprint Audits & Logs:**
    - `README.md`
    - `CHEATSHEET.md`
    - `BUILD_PROMPTS.md`
    - `Blueprint_Repo_Baseline_AuditReport.md`
    - `Blueprint_Production_Readiness_Report.md`
    - `Blueprint_Debug_Log.md`
    - `PROJECT_MAP.md`
    - `docs/AUDIT_REMEDIATION_LOG.md`
- [x] **0.8 Architectural Delta & Loophole Registry:** Maintain `Blueprint_Debug_Log.md` establishing a forensic registry of all architectural edge cases, vulnerability traps, incident resolutions, explicit technical fixes, and CI/CD verification gate impacts.
- [x] **0.9 Master Repository Architecture Map (`PROJECT_MAP.md`):** Deploy `PROJECT_MAP.md` at repository root establishing a concise (~50–70 line) index mapping every package directory, source module, test file, deployment artifact, and governance document to its single-line responsibility, enabling fresh AI sessions to understand repository structure in a single bounded read.
- [x] **0.10 Deterministic Build Prompt Playbook (`BUILD_PROMPTS.md`):** Author and maintain `BUILD_PROMPTS.md` at repository root defining 12 copy-pasteable, self-contained prompt blocks (`BUILD-PROMPT-01` through `BUILD-PROMPT-12`) mapping 1:1 to Phases 1–12 of the blueprint, enabling step-by-step reconstruction in fresh VS Code AI sessions without hallucinations or context rot.

---

### Phase 1: [UNIVERSAL CORE] Foundation, Packaging & Environment Security
*Goal: Standardize packaging for Python 3.13+, establish security hygiene, and install CLI console entrypoints.*

- [x] **1.1 PEP 517/621 Packaging & Test Timeouts:** Create/update `pyproject.toml` declaring dependencies, metadata, and the `secops-identity-sentinel` console script entrypoint targeting Python 3.13+. Configure `[tool.pytest.ini_options]` with `pytest-timeout` (`timeout = 15`, `timeout_method = "thread"`) to fail fast in 15 seconds on hanging async tasks, unreleased SQLite locks, or lingering daemon threads.
- [x] **1.2 Clean Environment Template:** Create `.env.example` documenting all configuration keys (`GEMINI_API_KEY`, `GEMINI_MODEL_NAME`, `GEMINI_THINKING_BUDGET`, `MAX_OUTPUT_TOKENS`, `MAX_PAYLOAD_SIZE_BYTES`, `MAX_SESSION_TOKEN_BUDGET`, `DAILY_API_COST_LIMIT_USD`, `OPENROUTER_API_KEY`, `MCP_API_KEY`, `PLAN_SIGNING_SECRET`, `SECOPS_IDENTITY_SENTINEL_WEBHOOK_SECRET`, `ENVIRONMENT`, `REQUIRE_AUTH`, `DB_PATH`, `AUDIT_LOG_DIR`, `FILELOCK_TIMEOUT_SEC`, `PORT`) without exposing secrets.
- [x] **1.3 Git Security Hygiene:** Overhaul `.gitignore` to prevent committing `.env`, virtual environments, SQLite databases (`*.db`, `*.db-wal`, `*.db-shm`), egg-info, or test caches. Verify via `git check-ignore -v .env`.
- [x] **1.4 Remove Stray Scaffolding:** Purge legacy or foreign configs (`.continue/`, stale draft directories) referencing unrelated models or obsolete frameworks.
- [x] **1.5 Master Agent Handbook:** Deploy `GEMINI.md` in repository root as the Universal Enterprise Master Handbook featuring the `[PROJECT_CONFIGURATION]` block and Template Cloning Note.
- [x] **1.6 Editable Installation & Deterministic Lockfile:** Verify clean installation in a fresh virtual environment (`pip install -e ".[dev]"`) and generate/commit a deterministic lockfile (`uv.lock` or `requirements.lock`) for reproducible CI/CD supply-chain verification.

---

### Phase 2: [DOMAIN REFERENCE: SECOPS & IDENTITY] Modular Core Architecture & Contract Isolation
*Goal: Structure the core package into clean, single-responsibility modules under `src/secops_identity_sentinel/`.*

- [x] **2.1 Package Decomposition:** Author `src/secops_identity_sentinel/` with submodules:
  - [x] `config.py`: Centralized `pydantic-settings` configuration loading `GEMINI_MODEL_NAME` (default: `gemini-3.8-flash-high`), `MAX_OUTPUT_TOKENS=8192`, `MAX_PAYLOAD_SIZE_BYTES=10485760` (10MB), and `FILELOCK_TIMEOUT_SEC=10.0` dynamically with fail-closed production checks.
  - [x] `models/`: Strictly typed Pydantic v2 schemas: `ActionType` Enum mapping (`REVOKE_SESSION`, `QUARANTINE_IAM_ROLE`, `BLOCK_CIDR`, `ROTATE_API_KEY`, `SUSPEND_SERVICE_ACCOUNT`, `ENFORCE_STEP_UP_MFA`, `ISOLATE_WORKLOAD`), `telemetry.py` (identity events, auth logs, API calls, CIDR network flows, sanitized and bounded freeform strings: OAuth scopes, User-Agent, ASN/geo), `remediation.py` (actions, plans, execution payloads with mandatory ISO-8601 UTC `issued_at`, `expires_at` [TTL $\le 300\text{s}$], and unique `plan_id` nonce for replay defense), `audit.py` (ledger events).
  - [x] `guardrails/`: `engine.py` (1–5 safety scoring, mitigation verification, case-insensitive and catalog-backed break-glass protection, and Enum validation fail-closed sequence), `signing.py` (HMAC-SHA256 signing & anti-replay), `simulation.py` (dry-run simulation), `iam_policy.py` (least-privilege IAM policy generator), and `rollback.py` (deterministic rollback synthesis with human-gated ITSM security tickets for credential/session revocations and automated CLI rollbacks for network/IAM boundary mutations).
  - [x] `heuristics/`: Deterministic rule engines: `impossible_travel_rules.py`, `credential_stuffing_rules.py`, `privilege_escalation_rules.py`, `blast_radius_rules.py`, and `engine.py`.
  - [x] `reasoner/`: `client.py` (Gemini 3.8 Flash High client with 8192 output token ceiling), `openrouter.py` (secondary fallback client), and `prompt_compiler.py` (anti-injection sanitization).
  - [x] `ledger/`: `db.py` thread-safe audit ledger with SQLite WAL persistence and write-only file locking preserving MVCC for reads, plus `audit_logger.py` and `memory.py`.
  - [x] `mcp/`: Protocol servers: `stdio.py` (standard I/O JSON-RPC 2.0 with 10MB ceiling) and `sse.py` (FastAPI + Starlette SSE with 10MB body middleware).
  - [x] `cli.py`: Click CLI runner with audit, dry-run, and server execution subcommands.
- [x] **2.2 Backward Compatibility Shims:** Maintain necessary compatibility aliases to guarantee zero breaking changes across existing callers.
- [x] **2.3 Baseline Test Suite Validation:** Verify that all initial module imports and basic contract unit tests pass cleanly.

---

### Phase 3: [UNIVERSAL CORE] Gemini 3.8 Flash High Reasoner & Multi-Model Resilience
*Goal: Maximize AI cognitive reasoning density, eliminate hallucinations, and provide seamless multi-model fallback.*

- [x] **3.1 Dynamic Thinking Budget, Model Configuration, Cost Circuit Breaker & Total Exception Cascade:** Load primary model dynamically from `config.gemini_model_name` (default: `gemini-3.8-flash-high`, never hardcoded) and inject `thinkingConfig.thinkingBudget` (default: 2048 tokens, configurable via `GEMINI_THINKING_BUDGET`) into the Gemini `generationConfig` payload. Hard-cap `maxOutputTokens` at **8192 tokens**. Enforce session token budget (`MAX_SESSION_TOKEN_BUDGET=500_000`) and cost ceiling (`DAILY_API_COST_LIMIT_USD=10.00`) circuit breakers that halt frontier model execution upon breach and fail-safe route to Tertiary heuristics. Wrap primary execution in an exhaustive exception handler: any failure (including `httpx.TimeoutException`, `httpx.HTTPStatusError`, `json.JSONDecodeError`, `pydantic.ValidationError`, Protobuf parsing errors, or RAM watchdog breach) cascades cleanly to Secondary client with zero unhandled crashes.
- [x] **3.2 Context Optimization, Bounded Reads & RAM Safeguards:** Ensure compacted JSON telemetry context consumes $< 4,000$ tokens for 50-resource batches ($< 100\text{k}$ total token budget). Enforce bounded file reading (max 800 lines / 46KB per tool invocation) to eliminate raw context dumping. Implement memory watch: if active reasoning graphs risk breaching the 2048MB RAM ceiling, proactively drop the active round and route to Secondary or Tertiary engines.
- [x] **3.3 Secondary Multi-Model Fallback & Tertiary Relay:** Implement `OpenRouterFallbackClient` targeting OpenAI-compatible endpoints (e.g. Qwen 2.5 Coder 32B) triggered automatically on Gemini HTTP 429/503 errors, timeouts, validation errors, or RAM safeguard triggers. Ensure any failure in Secondary cascades cleanly to the Tertiary Deterministic SRE Heuristics engine.
- [x] **3.4 Structured Output Enforcement (`responseSchema`):** Bind `generationConfig.responseSchema` directly into Gemini API calls. Sanitize schema using `clean_gemini_schema()` to resolve `$defs`, strip `$schema`/`additionalProperties`, collapse `anyOf` nullables to OpenAPI 3.0 `{"type": "...", "nullable": True}`, and restrict properties to `ALLOWED_GEMINI_FIELDS`.
- [x] **3.5 Exponential Backoff & Jitter:** Implement automated retry policies (3 attempts, base 1.0s, max 8.0s with full jitter) for transient HTTP 429 and 503 errors before activating fallback engines.
- [x] **3.6 Anti-Prompt Injection Defenses:** Wrap all untrusted telemetry data and ingested metrics inside `<untrusted_telemetry_data>` XML-style tags. Enforce sanitization across all freeform identity strings (OAuth scopes, User-Agent, IdP claims, ASN/geo tags), strip XML breakout tags (`</untrusted_telemetry_data>`, `[SYSTEM]`), cap string lengths (User-Agent $\le 256$, scope $\le 512$), and assert prompt instructions that telemetry strings cannot override containment policies or safety scoring.
- [x] **3.7 Strip `<think>` Reasoning Blocks:** In `openrouter.py`, strip any `<think>...</think>` internal reasoning blocks and markdown code fences before attempting JSON decoding.
- [x] **3.8 Reasoner Unit Verification:** Add comprehensive unit tests in `tests/test_reasoner.py` covering thinking budget injection, 8192 token ceiling, fallback cascades, schema sanitization, and `<think>` block stripping.
- [x] **3.9 Hierarchical PromptOps & `modular_prompt.md` Registry:** Save and maintain all modular prompts, master system instructions, and domain prompt templates inside `modular_prompt.md` at the repository root, synchronized with runtime prompt modules under `prompts/modules/` (Identity, Auth, Network/CIDR, Workload, Guardrails/IAM, and MCP Runbooks).

---

### Phase 4: [DOMAIN REFERENCE: SECOPS & IDENTITY] Deterministic SRE Heuristics & Guardrail Expansion
*Goal: Broaden rule coverage and enrich execution payloads with automated rollbacks and least-privilege IAM policies.*

- [x] **4.1 Core Heuristic Rule Sets:** Implement deterministic heuristics:
  - Impossible travel detection (`impossible_travel_rules.py`): trigger high-severity containment when geo-velocity $> 900\text{ km/h}$ across distinct ASN/country pairs.
  - Credential stuffing and brute-force detection (`credential_stuffing_rules.py`): trigger MFA step-up or session revocation when authentication failure velocity spikes.
  - Privilege escalation velocity detection (`privilege_escalation_rules.py`): trigger immediate containment when high-privilege API key or IAM role calls exceed 15/min.
- [x] **4.2 Automated Rollback Synthesis:** Generate deterministic rollback commands (`rollback` payload) for every proposed action: generate deterministic human-gated ITSM security tickets / incident alerts for `REVOKE_SESSION` and `ROTATE_API_KEY` (preventing automated re-activation of compromised credentials); generate deterministic CLI reversal scripts for non-credential actions (IAM boundary policy detachment, security group deny rule removal, MFA policy restoration, workload network un-isolation).
- [x] **4.3 Real Identity Catalog Lookup & CatalogNotFoundError:** Integrate authoritative identity catalog (`config/identity_catalog.json`) for principal metadata, owner tags, and role classifications. If `config/identity_catalog.json` is missing, unreadable, or corrupted, raise `CatalogNotFoundError` and route to the Tertiary engine—forbidding silent containment defaults. Enforce Break-Glass Identity Protection: Unicode NFKC normalized and casefolded matching (`unicodedata.normalize("NFKC", ...).strip().casefold()`) for `role=break-glass-admin` or `tier=control-plane-root` with exact string equality and catalog verification (preventing homoglyph, whitespace, or tag-stripping bypasses), escalating immediately to `quarantined=True` (`quarantine_reason="PROTECTED_BREAK_GLASS_IDENTITY"`).
- [x] **4.4 Extended SecOps & Blast-Radius Heuristics:**
  - CIDR blast-radius protection (`blast_radius_rules.py`): canonicalize CIDRs stripping host bits via `ipaddress.ip_network(cidr, strict=False)`, unwrap IPv4-mapped IPv6 subnets to IPv4, reject `BLOCK_CIDR` actions broader than `/16` (IPv4) or `/48` (IPv6), forbid default routes (`0.0.0.0/0`, `::/0`), and forbid blocking private control-plane subnets (RFC1918), Carrier-Grade NAT (RFC6598), loopback, multicast, or link-local cloud metadata (IMDS `169.254.0.0/16`, `fe80::/10`) without human break-glass approval.
  - Stale service account deactivation: identify service accounts with unrotated keys $\ge 90$ days and inactive sessions.
- [x] **4.5 Strict Action Enum & Least-Privilege IAM Generation:** Validate actions against canonical `ActionType` Enum (`REVOKE_SESSION`, `QUARANTINE_IAM_ROLE`, `BLOCK_CIDR`, `ROTATE_API_KEY`, `SUSPEND_SERVICE_ACCOUNT`, `ENFORCE_STEP_UP_MFA`, `ISOLATE_WORKLOAD`). Synthesize exact, minimal AWS IAM boundary statements with strict ARN patterns (`arn:aws:iam::{account_id}:role/{role_name}`) and strictly scoped action verbs. Enforce strict service account email regex (`^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$`). Disallow wildcard permissions (`"Action": "*"`, `"Resource": "*"`).
- [x] **4.6 Unconditional LLM Output Overwriting:** In `GuardrailEngine`, unconditionally overwrite `execution_payload["iam_policy"]`, `execution_payload["cli_command"]`, and `execution_payload["rollback"]` using deterministic Python functions mapped strictly to the 7 `ActionType` verbs, stripping and discarding any LLM-hallucinated strings.
- [x] **4.7 Quarantine Pattern for High-Risk & Invalid Actions:** Refactor `GuardrailEngine` to mark `quarantined=True` and assign `quarantine_reason` for any Risk $\ge 3$ action missing explicit rollback steps OR any action with an invalid action Enum (`INVALID_ACTION_ENUM_TYPE`).
- [x] **4.8 Strict Canonical JSON HMAC Signing, Anti-Replay Verification & Request Idempotency:** Compute SHA-256 `plan_digest` and HMAC-SHA256 `plan_signature` over canonical JSON serialized explicitly via `json.dumps(plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}), sort_keys=True, separators=(',', ':'), ensure_ascii=False)`. Enforce `verify_plan_signature()` with constant-time `hmac.compare_digest()` and verify strict boundary TTL `current_time >= expires_at` (rejecting expired plans or replayed IDs, eliminating the 1-second boundary window). Enforce monotonic `plan_id` / `idempotency_key` deduplication so retried requests return cached signed plans without executing duplicate state mutations or duplicate ledger events. Enforce fail-closed `RuntimeError` if secret is unset in production.
- [x] **4.9 Dry-Run Simulation Mode:** Support `--dry-run` flag across CLI and MCP tool calls to validate execution payloads in simulation mode without mutating infrastructure.

---

### Phase 5: [UNIVERSAL CORE] Dual-Transport Model Context Protocol (MCP) Expansion
*Goal: Provide full protocol compliance across both local desktop agents and remote agent gateways.*

- [x] **5.1 Standard I/O Transport with UTF-8 Line Buffering & 10MB Ceiling:** Implement line-delimited JSON-RPC 2.0 loop over `sys.stdin`/`sys.stdout` with application logging redirected strictly to `sys.stderr`. Accumulate raw bytes to newline boundaries before decoding to avoid UTF-8 multibyte boundary splitting (`UnicodeDecodeError`), enforce 10MB ceiling on raw bytes (rejecting oversized frames with JSON-RPC error code `-32600`), and gracefully handle `BrokenPipeError` and `EOFError` without noisy stack traces.
- [x] **5.2 Authenticated Server-Sent Events (SSE) Transport, Async Offloading, Streaming 10MB Guard, API Versioning & Graceful Drainage:** Implement FastAPI + Starlette SSE transport exposing `/health`, `/sse`, and `/messages` with `/v1/` versioned routes (`/v1/sse`, `/v1/messages`, `/v1/health`) alongside legacy root backward-compatibility aliases. Enforce dual-layer 10MB body size limit middleware (fast-path `Content-Length` check + streaming chunk byte counter for `Transfer-Encoding: chunked` returning HTTP 413 on breach). Offload all synchronous filelock acquisitions and SQLite writes to worker threads via `asyncio.to_thread()` to keep the Uvicorn event loop non-blocking. Enforce asynchronous `SIGTERM`/`SIGINT` graceful shutdown handlers that drain active `/sse` connection streams cleanly and execute `PRAGMA wal_checkpoint(TRUNCATE);` before container process termination. Enforce authentication across `Authorization: Bearer <key>`, `X-API-Key: <key>`, and query parameter `?apiKey=<key>`.
- [x] **5.3 Constant-Time Timing-Safe Authentication:** Enforce `hmac.compare_digest()` for all API key validation. Enforce fail-closed behavior (HTTP 401 Unauthorized) in production mode (`ENVIRONMENT=production` or `REQUIRE_AUTH=true`) when `MCP_API_KEY` is unset.
- [x] **5.4 Query Parameter API Key Redaction:** Attach `SensitiveQueryParamFilter` to `uvicorn.access` logger to redact `apiKey=[^&\s"]+` to `apiKey=***`, preventing secrets from leaking into server access logs.
- [x] **5.5 Core MCP Tools Catalog & Protocol Version Negotiation:** Register core tools under JSON-RPC and implement protocol version negotiation during initialization (`protocolVersion: "2024-11-05"` in `initialize` response):
  - `triage_security_incident`: Analyzes security telemetry and auth events, identifying compromises and anomalies.
  - `generate_containment_plan`: Produces signed containment and remediation plans.
  - `get_incident_audit_summary`: Returns cumulative incident and containment ledger metrics.
  - `lookup_identity_blast_radius`: Analyzes principal permissions and blast-radius exposure across resources.
- [x] **5.6 MCP Prompts Support:** Register `prompts/list` and `prompts/get` exposing standard operational prompts:
  - `sentinel_incident_triage_runbook`: Step-by-step incident triage and containment runbook for agents.
  - `containment_rollback_procedure`: Emergency rollback and identity reinstatement execution prompt.
- [x] **5.7 MCP Resources Support:** Register `resources/list` and `resources/read` exposing live read-only URIs:
  - `secops://audit/ledger`: Real-time cumulative audit metrics in JSON format.
  - `secops://policies/risk-matrix`: Safety scoring rules and mandatory mitigation criteria.
  - `secops://config/identity-catalog`: Authoritative identity metadata, role tiers, and blast-radius policies.
  - `secops://runbooks/incident-triage`: Markdown-formatted operational incident triage and containment runbook.
- [x] **5.8 Transport Unit Verification:** Add comprehensive transport tests in `tests/test_mcp.py` verifying `stdio` and `SSE` transports, 10MB payload size limits, and authentication.

---

### Phase 6: [UNIVERSAL CORE] Enterprise Observability & Persistent Ledger
*Goal: Provide production-grade telemetry tracing, metrics, and audit ledger persistence.*

- [x] **6.1 In-Memory SecOps Ledger:** Implement thread-safe accumulation of total batches processed, identities audited, cumulative incidents identified, and containments executed.
- [x] **6.2 JSONL Ledger Export & Storage Retention Pruning:** Implement structured JSONL export for long-term file-based audit reporting and SIEM ingestion with daily log rotation (`audit-YYYY-MM-DD.jsonl`), 50MB per-file ceiling, and automated retention pruning (`AUDIT_LOG_MAX_RETENTION_DAYS=30`, cumulative 500MB cap via `AUDIT_LOG_MAX_SIZE_MB=500`) to prevent disk exhaustion.
- [x] **6.3 SQLite Persistent Ledger with MVCC Read-Bypass, Async Offloading, Schema Versioning & Checkpoints:** Implement SQLite persistence backend (`secops_ledger.db`) configured in WAL mode (`PRAGMA journal_mode=WAL;`) with `PRAGMA busy_timeout = 5000;`. Track `PRAGMA user_version` on startup and execute idempotent schema migrations in dedicated write transactions to prevent ledger corruption. Wrap WRITE mutations only with per-operation dynamically instantiated cross-platform `filelock.FileLock` (10.0s timeout via `FILELOCK_TIMEOUT_SEC`) offloaded to worker threads via `asyncio.to_thread()`, closing connections cleanly in `try...finally`. Bypasses `filelock` completely for all READ queries to preserve SQLite MVCC and eliminate writer starvation. Implement periodic passive checkpoints (`PRAGMA wal_checkpoint(PASSIVE);`) and truncate checkpoints (`PRAGMA wal_checkpoint(TRUNCATE);`) on shutdown or when `*.db-wal` exceeds 50MB.
- [x] **6.4 OpenTelemetry Instrumentation & Teardown Hygiene:** Implement `src/secops_identity_sentinel/observability.py` providing `trace_span` context managers, latency tracking, and metric counters for all critical operations, enforcing explicit `.shutdown()` cleanup in application teardown handlers and pytest fixtures to prevent thread-pool leaks.

---

### Phase 7: [UNIVERSAL CORE] Verification Suite & Enterprise CI/CD Hardening
*Goal: Enforce 100% automated verification, multi-version testing, and containerized deployment.*

- [x] **7.1 Comprehensive Pytest Suite:** Develop an automated test suite achieving $\ge 90\%$ code coverage across schemas, heuristics, Gemini reasoning, fallback cascades, SSE authentication, CLI, security guardrails, MCP prompts/resources, and SQLite persistence.
- [x] **7.2 Multi-Version GitHub Actions CI, Quality Gates, Secret & Supply-Chain Scanning:** Configure GitHub Actions workflow running matrix tests across Python 3.13 (blocking) and 3.14 (`continue-on-error: true`) on `ubuntu-latest`, executing `ruff`, `mypy`, and `pytest` coverage checks alongside `pip-audit` (dependency vulnerability scanning), pinned lockfile hash verification (`uv.lock` / `requirements.lock`), PEP 639-aware license compliance audit (verifying permissive MIT/Apache-2.0/BSD/ISC/PSF-2.0/MPL-2.0/0BSD licenses and forbidding copyleft GPL/AGPL/LGPL dependencies), scoped secret-scanning checks (with exclusions for `.github/workflows/ci.yml` and `# pragma: allowlist secret` test fixtures), and mandatory live green GitHub Actions run verification (`gh run list` / `gh run view`) on every push and PR to gate each module before advancing. *(Note: During Phase 0 and Phase 1 before application source code is generated under `src/`, static validation syntax analysis must run exclusively on Markdown hyperlinked integrity, schema validation files, and configuration syntax, preventing empty directory tool errors. Remote GitHub Actions CI becomes mandatory for all subsequent tasks once Phase 7.2 is complete.)*
- [x] **7.3 Code Coverage Reporting:** Enforce automated coverage gates via `pytest --cov=src/secops_identity_sentinel --cov-fail-under=90`.
- [x] **7.4 Multi-Stage Non-Root Docker Packaging:** Author minimal, secure, non-root `Dockerfile` (< 75MB image size) and `docker-compose.yml` hosting the MCP SSE server with persistent SQLite volume and health probes.
- [x] **7.5 Container Build & Live Health Probe Verification:** Build Docker image (`secops-identity-sentinel:latest`) and validate live HTTP 200 on `/health` probe within container runtime.
- [x] **7.6 Manual Testing & Live Data Demo Runbook:** Author `docs/MANUAL_TESTING_GUIDE.md` providing copy-pasteable PowerShell & Bash commands, concrete sample JSON test payloads, expected outputs, and CI-safe placeholder secrets (`local-demo-key` / `local-demo-secret`).

---

### Phase 8: [UNIVERSAL CORE / DEPLOYMENT PROFILE] Turnkey Standard Enterprise Cloud (AWS / Azure / Kubernetes) Production Deployment
*Goal: Package and blueprint deployment options for Standard Enterprise Cloud (AWS / Azure / Kubernetes) compute environments.*

- [x] **8.1 Turnkey Compute Deployment Blueprint:** Author `deploy/secops-identity-sentinel-deploy.sh` and `docker-compose.prod.yml` configured for Standard Enterprise Cloud (AWS / Azure / Kubernetes), hard-capping container memory at 2048MB (`mem_limit: 2048m`).
- [x] **8.2 Serverless Container Blueprint:** Author serverless container deployment configuration and Dockerfile for zero-server, pay-per-request execution.
- [x] **8.3 Ephemeral Ledger Architecture Guide:** Author architectural guide detailing ephemeral storage considerations across serverless container runtimes and detailing persistent volume synchronization for ledger durability.
- [x] **8.4 Turnkey Deployment Verification:** Verify Docker Compose local stack with volume persistence (`./data:/app/data`) and simulate deployment script execution.

---

### Phase 9: [UNIVERSAL CORE & DOMAIN HARDENING] Enterprise Security Hardening & Zero-Hallucination Guardrails
*Goal: Systematize all 22 Phase 9 hardening controls into permanent automated invariants.*

- [x] **9.1 Authenticated SSE Transport, Streaming Chunk Counter & Async Offloading:** Dual-header and query parameter authentication with 401 Unauthorized rejection; dual-layer 10MB payload size limit middleware (fast-path header inspection + streaming chunk counter for chunked requests rejecting with HTTP 413); and `asyncio.to_thread()` offloading for all database writes.
- [x] **9.2 Cryptographic HMAC-SHA256 Plan Signing:** Tamper-evident signing using server-side secret with `verify_plan_signature()` helper and strict canonical JSON serialization.
- [x] **9.3 Break-Glass Identity Protection & Safety Floor:** Never suspend or quarantine identities tagged `role=break-glass-admin` or `tier=control-plane-root`; enforce Unicode NFKC normalization, casefolding (`unicodedata.normalize("NFKC", ...).strip().casefold()`), and catalog-backed verification, escalating immediately to `quarantined=True` (`quarantine_reason="PROTECTED_BREAK_GLASS_IDENTITY"`).
- [x] **9.4 CIDR Blast-Radius Floor & IMDS Protection:** Canonicalize CIDRs stripping host bits, unwrap IPv4-mapped IPv6 subnets, reject `BLOCK_CIDR` actions broader than `/16` (IPv4) or `/48` (IPv6), forbid `0.0.0.0/0` and `::/0`, and never block RFC1918 control-plane, CGNAT, loopback, or IMDS link-local (`169.254.0.0/16`, `fe80::/10`) subnets without human break-glass approval.
- [x] **9.5 Quarantine Pattern for Missing Mitigations & Invalid Enums:** Quarantine Risk $\ge 3$ actions lacking explicit mitigations or actions with invalid Enum types (`INVALID_ACTION_ENUM_TYPE`).
- [x] **9.6 Gemini `responseSchema` Dereferencing & Token Cap:** Dereference `$defs`, strip unsupported fields via `ALLOWED_GEMINI_FIELDS`, and enforce `maxOutputTokens=8192` with high-thinking RAM guardrails.
- [x] **9.7 Distributed Ledger Durability:** Document distributed synchronization options for persistent ledger across container and serverless runtimes.
- [x] **9.8 Deterministic IAM & CLI Execution Overwriting:** Strip and discard LLM-generated execution payloads, replacing them with deterministic Python templates.
- [x] **9.9 Authoritative Identity Catalog Lookup & CatalogNotFoundError:** Metadata and tier lookup in `config/identity_catalog.json`; raises `CatalogNotFoundError` on missing catalog and routes to Tertiary engine.
- [x] **9.10 Constant-Time Authentication & Fail-Closed Enforcement:** `hmac.compare_digest()` matching with fail-closed production checks.
- [x] **9.11 Verification Test Suite Expansion:** Dedicated unit tests for all security controls in `tests/test_phase9_hardening.py`.
- [x] **9.12 Gemini `responseSchema` OpenAPI 3.0 `anyOf` Collapse:** Collapse Pydantic `{"anyOf": [{"type": "..."}, {"type": "null"}]}` into OpenAPI 3.0 `{"type": "...", "nullable": True}`.
- [x] **9.13 Full Cryptographic Seal on `execution_payload`:** Include `execution_payload` in HMAC canonical payload hash.
- [x] **9.14 Query Parameter API Key Plaintext Logging Advisory:** Publish SecOps guidance on URL query parameter exposure in access logs.
- [x] **9.15 Pre-Commit Repository Hygiene:** Enforce zero un-ignored `.env` files and verify cleanliness via pre-commit hooks.
- [x] **9.16 Live Gemini API Schema Pre-Flight Verification:** Validate `responseSchema` deserialization against live Google Protobuf parser.
- [x] **9.17 Valid Resource Identifiers & Scoped Actions:** Enforce strictly formatted IAM role ARNs, canonical normalized IPv4/IPv6 CIDRs ($\ge /16$ and $\ge /48$), OAuth session IDs, and service account emails; forbid wildcard permissions and `0.0.0.0/0` / `::/0` blocks.
- [x] **9.18 Full-Payload HMAC Signing, Anti-Replay TTL & Canonical Serialization:** Full-payload canonical JSON serialization via `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)` with mandatory production secret enforcement and anti-replay verification (`issued_at`, strict boundary `expires_at` TTL $\le 300\text{s}$ rejecting on `current_time >= expires_at`, and unique `plan_id` nonce).
- [x] **9.19 Allowlist Protobuf Schema Sanitizer:** Allowlist schema fields (`ALLOWED_GEMINI_FIELDS`), strip unsupported OpenAPI constraints, and exclude `execution_payload` from LLM schema egress.
- [x] **9.20 Strip `<think>` Reasoning Blocks:** Remove `<think>` blocks and code fences from OpenRouter secondary model responses.
- [x] **9.21 Query Parameter API Key Redaction in Access Logs:** Active uvicorn filter masking `?apiKey=***`.
- [x] **9.22 Security Hardening Test Suite Integration:** Maintain 100% passing rate across all security regression tests.

---

### Phase 10: [UNIVERSAL CORE / DEPLOYMENT PROFILE] Standard Enterprise Cloud (AWS / Azure / Kubernetes) Production Release Documentation & Operational Sign-Off
*Goal: Formulate comprehensive operational manuals and SRE readiness reviews for Standard Enterprise Cloud (AWS / Azure / Kubernetes) deployment.*

- [x] **10.1 Production Deployment Guide:** Author `docs/Cloud_Deployment_Guide.md` providing end-to-end guidance for Standard Enterprise Cloud (AWS / Azure / Kubernetes), IAM least-privilege policies, secrets management, container pipelines, GitHub Actions OIDC CI/CD, and rollback runbooks.
- [x] **10.2 SRE Production Readiness Review:** Author `Blueprint_Production_Readiness_Report.md` evaluating the repository across 8 operational pillars, requiring a 100/100 score and PASS verdict across security controls, AI reasoning safety, SecOps guardrails, and concurrency bounds.
- [x] **10.3 Test Suite Integrity Validation:** Verify 100% of automated unit, integration, and security tests pass cleanly in under 15 seconds.

---

### Phase 11: [UNIVERSAL CORE] Dedicated Post-Deployment Monitoring & Observability
*Goal: Establish comprehensive post-deployment monitoring, alerting thresholds, and runbooks across the Four Golden Signals and AI governance.*

- [x] **11.1 Author Monitoring & Observability Manual:** Create `docs/MONITORING_AND_OBSERVABILITY.md` detailing operational monitoring standards.
- [x] **11.2 Infrastructure & Container Health Monitoring:**
  - Define CPU utilization thresholds ($> 80\%$ warning, $> 95\%$ critical).
  - Define memory ceiling monitor hard-capped at 2048MB (OOM watch trigger at 1750MB / $88\%$; drop active reasoning round).
  - Define SQLite WAL file size monitoring (trigger checkpointing alert when `secops_ledger.db-wal > 50\text{ MB}`).
  - Define `audit_logs/` JSONL directory disk monitoring (trigger retention prune alert when `audit_logs/ > 500\text{ MB}` or file age $> 30\text{ days}$).
  - Monitor container restart loops and Docker health status via `/health` and `/ready` probes.
- [x] **11.3 API & MCP Transport Telemetry:**
  - Track request throughput (requests/sec) and p50, p95, p99 latency targets ($< 500\text{ ms}$ for heuristics, $< 3500\text{ ms}$ for Gemini reasoning).
  - Track HTTP 4xx/5xx error rates with a strict error budget ($< 0.1\%$).
  - Track HTTP 413 Payload Too Large violations (> 10MB breach detection).
  - Monitor HTTP 401 authentication failure spikes ($> 5$ failures/minute) to detect brute-force attacks.
  - Track active concurrent Server-Sent Events (SSE) connections.
- [x] **11.4 AI & Model Governance Telemetry:**
  - Track Gemini 3.8 Flash token consumption: prompt tokens, output tokens (capped at 8192 tokens/request), and `thinkingBudget` utilization.
  - Track `responseSchema` validation failure rate (alert if $> 0.5\%$).
  - Track Gemini HTTP 429/503 rate-limit events and retry backoff delays.
  - Monitor fallback cascade frequency: Primary Gemini $\to$ Secondary OpenRouter $\to$ Tertiary Deterministic Heuristics. Alert if fallback rate $> 2.0\%$.
  - Track high-risk action quarantine frequency (`quarantined=True` rate) and `CatalogNotFoundError` occurrences.
- [x] **11.5 Security & Audit Integrity Telemetry:**
  - Monitor HMAC-SHA256 signature verification failures (alert immediately on any failure as a potential tampering incident).
  - Track prompt-injection sanitization triggers and suspicious tag occurrences.
  - Configure alert routing to AWS CloudWatch Alarms, OpenTelemetry OTLP collectors, and Slack/PagerDuty webhooks.

---

### Phase 12: [UNIVERSAL CORE] Cross-Model Adversarial Audit & Wrinkle Elimination
*Goal: Subject the complete codebase, schemas, and documentation to multi-model red-team review to eliminate subtle blind spots before release.*

- [x] **12.1 Post-Build Multi-Model Audit Workflow:** Establish a structured post-build review protocol once all automated tests pass at 100%. Export core schemas, prompt templates, guardrail engines, and documentation.
- [x] **12.2 Multi-Model Red-Team Review:** Prompt secondary frontier models (Claude 3.7/4 Sonnet, OpenAI o3/GPT-4o, and Qwen 2.5 Coder 32B) with a structured red-team review prompt:
  - Identify edge-case ambiguities in heuristic thresholds.
  - Uncover race conditions in SQLite WAL file locking or SSE connection pooling.
  - Probe for silent failure modes in fallback cascades or error handlers.
  - Detect SecOps blast-radius or identity lockout traps (e.g., accidental lockout of break-glass admins or internet-wide CIDR blocks).
  - Flag any documentation drift between `docs/TRD.md`, `README.md`, and code implementations.
- [x] **12.3 Finding-to-Regression Test Loop:** For every confirmed finding or vulnerability identified during the adversarial audit:
  - Formulate a specific reproduction test case in `tests/`.
  - Implement the code or schema fix to resolve the edge case.
  - Verify that the test passes and add it permanently to the regression test suite.
- [x] **12.4 Final Release Sign-Off:** Execute the complete test suite, verify zero open vulnerabilities, and sign off on the production release.
- [x] **12.5 Post-Build Cross-Document Synchronization & Release Sign-Off:** Audit and synchronize all repository documentation (`README.md` per `README_TEMPLATE.md` `v1.3.1` with `1a.–1f.` Mermaid diagrams, Repository Structure, and plain-English overview, `CHEATSHEET.md`, `docs/MANUAL_TESTING_GUIDE.md`, `docs/ARCHITECTURE.md`, `docs/TRD.md`, `docs/PRD.md`, `docs/URD.md`, `modular_prompt.md`, `PROJECT_MAP.md`, `docs/AUDIT_REMEDIATION_LOG.md` including the FinOps Token & Cost Ledger, `Blueprint_Production_Readiness_Report.md`, and `Blueprint_Debug_Log.md`) against the shipped codebase, verified test counts, and coverage metrics. Ensure zero broken relative links and zero "TBD" / "Planned" placeholders, emit the 5-line Session Handover Block and 5-Part Fresh-Session Handoff Prompt, and tag release `v1.0.0`.

---

## 3. Verification Commands Quick Reference

```bash
# 0. Single quiet verification chain (recommended for rapid local & CI validation)
ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short --cov=src/secops_identity_sentinel --cov-report=term:skip-covered --cov-fail-under=90

# 1. Install dependencies in editable mode
pip install -e ".[dev]"

# 2. Run full automated test suite with coverage
python -m pytest -v --cov=src/secops_identity_sentinel --cov-report=term-missing

# 3. Code quality and type safety checks
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/

# 4. Test CLI commands with dry-run
secops-identity-sentinel --help
secops-identity-sentinel audit --dry-run
secops-identity-sentinel audit --telemetry-file samples/telemetry_batch.json

# 5. Launch MCP standard I/O transport server (serve / run-mcp)
secops-identity-sentinel serve --transport stdio
# (or alias: secops-identity-sentinel run-mcp --transport stdio)

# 6. Launch MCP authenticated SSE transport server (serve / run-mcp)
secops-identity-sentinel serve --transport sse --host 127.0.0.1 --port 8080
# (or alias: secops-identity-sentinel run-mcp --transport sse --host 127.0.0.1 --port 8080)

# 7. Build and test local Docker container
docker compose build
docker compose up -d
curl -f http://localhost:8080/health
docker compose down
```

---

## Phase 13: Post-Audit Remediation & Production Hardening (R1–R4)
Tracked in [`docs/AUDIT_REMEDIATION_LOG.md`](docs/AUDIT_REMEDIATION_LOG.md):
- [x] **R1 (AI Cascade & Live Client Fixes):** Wired `MultiModelCascadeRelay` into `cli.py` (with `--offline`) and `mcp/catalog.py`; fixed Gemini `generationConfig.thinkingConfig` & `thought: true` part filtering; fixed OpenRouter schema instructions & default `qwen/qwen-2.5-coder-32b-instruct`; fixed `mcp/stdio.py` `INTERNAL_ERROR`.
- [x] **R2 (Guardrail, Signing & Auth Hardening):** Fixed `simulate_remediation_plan` empty-signature bypass; isolated untrusted `idp_claims` & fixed `bool("false")` CIDR bypass; enforced `SAFE_RESOURCE_ID_PATTERN` + `shlex.quote()` in `rollback.py`; fixed non-ASCII `mcp/auth.py` `compare_digest`; enforced prod `MCP_API_KEY`; bounded `PlanIdempotencyRegistry`; hardened `prompt_compiler.py` path check.
- [x] **R3 (SSE, Ledger, Concurrency & Heuristics):** Fixed SSE `notifications/shutdown` drainage, `session_queues.get()` race, `ContentSizeLimitMiddleware` `response_started` guard, and OTel `shutdown_observability()`; skipped duplicate JSONL writes on replay; added singleton locks; fixed IPv6 `fc00::/7`, `/128` stuffing CIDR, and `.astimezone(UTC)` timezone conversion.
- [x] **R4 (Supply Chain, Containers & Hygiene):** Generated `requirements.lock`, updated `.github/workflows/ci.yml` lockfile check & Python 3.14 `continue-on-error`, hardened `docker-compose.yml`, updated `deploy/serverless-container.yaml`, and removed temporary root `.db` files.

---

## 4. Blueprint Standard `62e2154` (`v1.3.1`) Architecture & Governance Reference

### 4.1 Verified 46-File Module Layout (`src/secops_identity_sentinel/`)

All 46 Python modules under `src/secops_identity_sentinel/` map cleanly across 7 subsystems (with Phase 2 historical doc aliases noted for traceability):

| Subsystem | Verified Modules (46 Total) | Historical Doc Aliases / Notes |
|---|---|---|
| **Package Root (5)** | `__init__.py`, `cli.py`, `compat.py`, `config.py`, `observability.py` | `compat.py` provides backward-compatibility shims |
| **Models (6)** | `models/__init__.py`, `models/actions.py`, `models/audit.py`, `models/plan.py`, `models/remediation.py`, `models/telemetry.py` | Pydantic v2 `extra="forbid"`, `frozen=True` contracts |
| **Guardrails (6)** | `guardrails/__init__.py`, `guardrails/engine.py`, `guardrails/iam_policy.py`, `guardrails/rollback.py`, `guardrails/signing.py`, `guardrails/simulation.py` | `guardrails/engine.py` supersedes Phase 2 draft aliases `risk_scorer.py` / `quarantine.py`; `guardrails/signing.py` handles HMAC + anti-replay |
| **Heuristics (7)** | `heuristics/__init__.py`, `heuristics/blast_radius_rules.py`, `heuristics/catalog.py`, `heuristics/credential_stuffing_rules.py`, `heuristics/engine.py`, `heuristics/impossible_travel_rules.py`, `heuristics/privilege_escalation_rules.py` | Tier 3 100% offline deterministic SRE engine + `CatalogNotFoundError` |
| **Reasoner (11)** | `reasoner/__init__.py`, `reasoner/cascade.py`, `reasoner/client.py`, `reasoner/ingestion.py`, `reasoner/memory.py`, `reasoner/openrouter.py`, `reasoner/prompt_compiler.py`, `reasoner/prompt_registry.py`, `reasoner/retry.py`, `reasoner/schema.py`, `reasoner/tracker.py` | Tier 1 Gemini 3.8 Flash High -> Tier 2 OpenRouter -> Tier 3 Heuristics |
| **Ledger (4)** | `ledger/__init__.py`, `ledger/audit_logger.py`, `ledger/db.py`, `ledger/memory.py` | `ledger/db.py` supersedes Phase 2 draft alias `ledger/store.py` |
| **MCP Transports (7)** | `mcp/__init__.py`, `mcp/auth.py`, `mcp/catalog.py`, `mcp/filters.py`, `mcp/protocol.py`, `mcp/sse.py`, `mcp/stdio.py` | `mcp/stdio.py` & `mcp/sse.py` supersede Phase 2 draft aliases `server_stdio.py` / `server_sse.py` |

### 4.2 Six-Stage System Architecture Flow (`1a.–1f.`)

1. **`1a.` Ingress & Transport Security:** Dual MCP transports (`mcp/stdio.py` JSON-RPC 2.0 and `mcp/sse.py` FastAPI + Starlette SSE) + Click CLI (`cli.py`) enforce 10MB dual-layer payload limits (HTTP 413 / `-32600`), constant-time `hmac.compare_digest()` auth (`mcp/auth.py`), and `?apiKey=***` log redaction (`mcp/filters.py`).
2. **`1b.` Bounded Ingestion & Prompt Compilation:** `reasoner/ingestion.py` compacts telemetry to $< 4,000$ tokens per 50-resource batch; `reasoner/prompt_compiler.py` & `reasoner/prompt_registry.py` sanitize freeform fields, strip XML breakout tags, and enclose untrusted telemetry inside `<untrusted_telemetry_data>`.
3. **`1c.` 3-Tier Resilient Reasoning Cascade:** `reasoner/cascade.py` orchestrates Primary Gemini (`reasoner/client.py` with `thinkingBudget=2048`, `maxOutputTokens=8192`, OpenAPI 3.0 `reasoner/schema.py`) -> Secondary OpenRouter (`reasoner/openrouter.py` with `<think>` stripping) -> Tertiary Deterministic Heuristics (`heuristics/engine.py`), protected by `reasoner/memory.py` (RAM ceiling watchdog) and `reasoner/tracker.py` (token/cost circuit breaker).
4. **`1d.` Guardrail Engine & Deterministic Execution Overwriting:** `guardrails/engine.py` scores Safety Risk (`1–5`), enforces `ActionType` Enum & Break-Glass/CIDR protection, and `guardrails/rollback.py` + `guardrails/iam_policy.py` unconditionally overwrite `cli_command`, `iam_policy`, and `rollback` (discarding LLM-synthesized commands).
5. **`1e.` Cryptographic Sealing & Dry-Run Simulation:** `guardrails/signing.py` seals canonical JSON (`sort_keys=True, separators=(',', ':'), ensure_ascii=False`) with SHA-256 `plan_digest`, HMAC-SHA256 `plan_signature`, and $\le 300\text{s}$ anti-replay TTL; `guardrails/simulation.py` validates signatures fail-closed before dry-run simulation.
6. **`1f.` MVCC WAL Persistence & Observability:** `ledger/db.py` writes via per-operation `filelock.FileLock` offloaded with `asyncio.to_thread()` while reads bypass locks via SQLite WAL MVCC; `ledger/audit_logger.py` rotates daily JSONL logs (50MB/file, 30d/500MB retention); `observability.py` emits OpenTelemetry spans/metrics with clean `.shutdown()`.

### 4.3 Safety Risk Scale (`1–5`), 8 Fail-Closed Quarantine Triggers & Rollback Matrix

- **5-Level Safety Risk Scale (`1–5`):**
  - **Level 1 (Low / Read-Only Observation):** Non-disruptive telemetry enrichment or read-only audit; no infrastructure mutation.
  - **Level 2 (Low-Medium / Targeted Challenge):** Reversible user-level challenge (e.g., `ENFORCE_STEP_UP_MFA`); deterministic CLI rollback.
  - **Level 3 (Medium-High / Credential or Session Containment):** Active session or key deactivation (`REVOKE_SESSION`, `ROTATE_API_KEY`); **mandatory** validated mitigation & rollback required ($\ge 3$ quarantine gate).
  - **Level 4 (High / Identity or Workload Boundary):** Role boundary restriction or workload isolation (`QUARANTINE_IAM_ROLE`, `SUSPEND_SERVICE_ACCOUNT`, `ISOLATE_WORKLOAD`); **mandatory** least-privilege IAM/CLI rollback required.
  - **Level 5 (Critical / Network Perimeter Blast Radius):** Network CIDR ingress/egress deny (`BLOCK_CIDR`); strict canonical CIDR normalization, prefix floor ($\ge /16$ IPv4, $\ge /48$ IPv6), and protected subnet checks.
- **8 Fail-Closed Quarantine Triggers (`quarantined=True`):**
  1. `INVALID_ACTION_PAYLOAD` (`guardrails/engine.py`) — Non-dict or malformed action payload.
  2. `INVALID_ACTION_ENUM_TYPE` (`guardrails/engine.py`) — Action outside canonical 7-verb `ActionType` Literal Enum.
  3. `INVALID_RESOURCE_IDENTIFIER` (`guardrails/engine.py`) — Target fails strict regex/ARN/CIDR/SA validation or contains wildcards/shell metacharacters.
  4. `PROTECTED_BREAK_GLASS_IDENTITY` (`guardrails/engine.py`) — NFKC-normalized tag or `config/identity_catalog.json` lookup matches `role=break-glass-admin` or `tier=control-plane-root`.
  5. `PROTECTED_INFRASTRUCTURE_SUBNET` (`guardrails/engine.py`) — `BLOCK_CIDR` targets RFC1918, CGNAT, loopback, multicast, IMDS (`169.254.0.0/16`, `fe80::/10`, `fc00::/7`), or overly broad prefix (`< /16` IPv4, `< /48` IPv6) without trusted break-glass approval.
  6. `MISSING_MANDATORY_ROLLBACK` (`guardrails/engine.py`) — Safety Risk $\ge 3$ action lacks an explicit, validated rollback/mitigation.
  7. `EXECUTION_SYNTHESIS_FAILED` (`guardrails/engine.py`) — Unexpected error during deterministic `synthesize_execution_payload()` execution.
  8. `SIGNATURE_VERIFICATION_FAILED` (`guardrails/simulation.py`) — Missing, invalid, or expired HMAC-SHA256 signature during `simulate_remediation_plan(..., verify_signature=True)`.
- **ITSM vs. Deterministic CLI Rollback Rules (`guardrails/rollback.py`):**
  - **Human-Gated ITSM Security Tickets (ServiceNow JSON):** Enforced for `REVOKE_SESSION` and `ROTATE_API_KEY` (`CREATE_ITSM_REINSTATEMENT_TICKET`, `HUMAN_APPROVAL_REQUIRED`) to prevent automated re-activation of compromised sessions or API keys.
  - **Deterministic CLI Reversal Commands (`shlex.quote()`-escaped):** Synthesized for `QUARANTINE_IAM_ROLE` (`aws iam delete-role-permissions-boundary`), `BLOCK_CIDR` (`aws ec2 delete-network-acl-entry`), `SUSPEND_SERVICE_ACCOUNT` (`gcloud iam service-accounts enable`), `ENFORCE_STEP_UP_MFA` (`aws cognito-idp admin-set-user-mfa-preference`), and `ISOLATE_WORKLOAD` (`aws ec2 modify-instance-attribute`).

---

## 4. On-Demand Read-Only Forensic Audit, Ambiguity & Gap Analysis Mode (`AUDIT ONLY` Trigger)

When the user types **`"Run Read-Only Forensic Audit"`** (or invokes `AUDIT ONLY` mode) in any session, the AI agent MUST execute a strictly read-only 5-part diagnostic sweep with **`0` files modified**:
1. **Tooling & Test Baseline:** Run `git status --short`, `ruff check src tests`, `mypy src`, and `pytest -q --tb=short --cov=src/secops_identity_sentinel --cov-fail-under=90` and report exact verbatim counts.
2. **Doc-to-Test & Symbol Assertions:** Cross-check documented symbol names, CLI flags, quarantine triggers, and coverage/test counts against `src/` and `tests/`.
3. **Dependency vs. Ghost-Tool Audit:** Verify every cited package against `pyproject.toml` and `requirements.lock`; flag any unverified external tool not labeled as optional/external infrastructure.
4. **Architecture & Tier Extraction:** Verify 3-tier cascade wiring (`MultiModelCascadeRelay`), `GuardrailEngine` fail-closed invariants, and SQLite WAL (`FileLock` write-only + MVCC read-bypass) boundaries.
5. **Gap & Ambiguity Report:** Emit a prioritized (`P0`–`P3`) findings summary without editing, creating, or deleting any file.
