# Repository Architecture Map: secops-identity-sentinel

This map provides a concise, high-density architectural index of the repository. Fresh AI agent sessions and engineers should consult this single reference to locate all 46 Python modules, governance handbooks, tests, and deployment assets in a single bounded read without directory scanning.

| Path / Directory | Type | Primary Role & Operational Responsibility |
|---|---|---|
| `GEMINI.md` | Governance | Universal Master Handbook (`v1.3.1`): Phase -1 PLAN gate, invariants, security & coding standards |
| `CLAUDE.md` | Governance | Synchronized Claude Code Master Handbook (`v1.3.1` full parity with `GEMINI.md`) |
| `.cursorrules` | Governance | Synchronized Cursor IDE ruleset (`v1.3.1` full parity with `GEMINI.md`) |
| `Enterprise_Blueprint.md` | Roadmap | 13-phase engineering roadmap (Phases 0–13 + `v1.3.1` reference) with CI/CD quality gates |
| `PROJECT_MAP.md` | Index | High-density architectural index mapping all 46 source modules and repo artifacts |
| `README.md` | Hub | Master Navigation Hub (`README_TEMPLATE.md` `v1.3.1` with `1a.–1f.` Mermaid diagrams) |
| `CHEATSHEET.md` | Playbook | Executive screen-share hook, symbol table, trade-offs, and 12 Architect & SecOps Q&As |
| `init_project.py` | Tooling | Zero-dependency universal scaffolding tool to clone governance framework for new projects |
| `modular_prompt.md` | PromptOps | Master centralized prompt registry synchronized with `prompts/modules/` |
| `BUILD_PROMPTS.md` | Playbook | Deterministic phase-by-phase VS Code engineering build prompt playbook (Phases 1–13) |
| `Blueprint_Repo_Baseline_AuditReport.md` | Audit | Phase 0.1 repository baseline security and architecture audit report |
| `Blueprint_Production_Readiness_Report.md` | SRE Review | SRE production readiness review across 8 operational pillars |
| `Blueprint_Debug_Log.md` | Forensic Log | Structured incident log and historical architectural loophole registry |
| `pyproject.toml` | Packaging | PEP 517/621 packaging, tool configs (`ruff`, `mypy`, `pytest` with 15s timeout) |
| `requirements.lock` | Supply Chain | Pinned deterministic Python dependency lockfile verified in CI |
| `Dockerfile` | Container | Multi-stage non-root container packaging running as UID 10001 (`sentinel`) |
| `deploy/Dockerfile.serverless` | Container | Serverless container image definition for pay-per-request cloud runtimes |
| `docker-compose.yml` / `.prod.yml` | Orchestration | Local dev & hardened production Docker Compose stacks (2048MB cap, read-only rootfs) |
| `.env.example` | Environment | Non-secret environment variable template documenting all runtime configuration keys |
| `src/secops_identity_sentinel/__init__.py` | Package Root | Package entrypoint exporting canonical version (`__version__ = "1.0.0"`) |
| `src/secops_identity_sentinel/compat.py` | Compatibility | Backward-compatibility shims and legacy import aliases |
| `src/secops_identity_sentinel/config.py` | Configuration | Pydantic-settings config with dynamic loading and fail-closed production checks |
| `src/secops_identity_sentinel/cli.py` | CLI Interface | Click CLI runner for `audit` (`--offline`, `--dry-run`), `serve`, and `run-mcp` |
| `src/secops_identity_sentinel/observability.py` | Telemetry | OpenTelemetry tracing spans, metrics, exception redaction, and `.shutdown()` teardown |
| `src/secops_identity_sentinel/models/__init__.py` | Schema | Exports canonical Pydantic v2 contracts (`extra="forbid"`, `frozen=True`) |
| `src/secops_identity_sentinel/models/actions.py` | Schema | Canonical 7-verb `ActionType` Literal Enum and action validation types |
| `src/secops_identity_sentinel/models/audit.py` | Schema | Structured schemas for persistent SQLite/JSONL ledger entries and SIEM records |
| `src/secops_identity_sentinel/models/plan.py` | Schema | `SignedRemediationPlan` contract with `issued_at`, `expires_at` ($\le 300\text{s}$), `plan_id` |
| `src/secops_identity_sentinel/models/remediation.py` | Schema | Remediation action, `ExecutionPayload`, and `TriageAnalysisResponse` schemas |
| `src/secops_identity_sentinel/models/telemetry.py` | Schema | Bounded schemas for identity auth logs, API calls, CIDR flows, and session events |
| `src/secops_identity_sentinel/guardrails/__init__.py` | Guardrail | Exports `GuardrailEngine`, signing, simulation, IAM policy, and rollback helpers |
| `src/secops_identity_sentinel/guardrails/engine.py` | Guardrail | Safety scoring (1–5), 7 fail-closed engine quarantine triggers, deterministic overwrite |
| `src/secops_identity_sentinel/guardrails/iam_policy.py` | Guardrail | Least-privilege IAM deny policy generator and `NotAction`/`NotResource` wildcard checks |
| `src/secops_identity_sentinel/guardrails/rollback.py` | Guardrail | `SAFE_RESOURCE_ID_PATTERN`, `shlex.quote()` CLI synthesis, and ServiceNow ITSM tickets |
| `src/secops_identity_sentinel/guardrails/signing.py` | Cryptography | Canonical JSON HMAC-SHA256 signing, `hmac.compare_digest()`, `PlanIdempotencyRegistry` |
| `src/secops_identity_sentinel/guardrails/simulation.py` | Simulation | Dry-run plan simulation with fail-closed `SIGNATURE_VERIFICATION_FAILED` check |
| `src/secops_identity_sentinel/heuristics/__init__.py` | Rule Engine | Exports `DeterministicHeuristicsEngine` and domain rule evaluators |
| `src/secops_identity_sentinel/heuristics/blast_radius_rules.py` | Rule Engine | CIDR canonicalization, IPv4-mapped unwrap, IMDS/RFC1918/ULA protection, stale SAs |
| `src/secops_identity_sentinel/heuristics/catalog.py` | Rule Engine | Authoritative `config/identity_catalog.json` loader with `CatalogNotFoundError` |
| `src/secops_identity_sentinel/heuristics/credential_stuffing_rules.py` | Rule Engine | Auth failure velocity detection triggering MFA step-up or session revocation |
| `src/secops_identity_sentinel/heuristics/engine.py` | Rule Engine | Tier 3 offline `DeterministicHeuristicsEngine` orchestrating all rule modules |
| `src/secops_identity_sentinel/heuristics/impossible_travel_rules.py` | Rule Engine | Geo-velocity calculation ($> 900\text{ km/h}$) with UTC normalization & out-of-order guard |
| `src/secops_identity_sentinel/heuristics/privilege_escalation_rules.py` | Rule Engine | High-velocity API key / IAM privilege escalation detection ($> 15\text{/min}$) |
| `src/secops_identity_sentinel/ledger/__init__.py` | Ledger | Exports `LedgerDB`, `AuditLogger`, and `InMemoryMetricsLedger` |
| `src/secops_identity_sentinel/ledger/audit_logger.py` | Audit Log | Daily-rotating JSONL audit logger (50MB/file, 30d/500MB retention pruning) |
| `src/secops_identity_sentinel/ledger/db.py` | Concurrency/DB | SQLite WAL ledger with MVCC read-bypass, per-op `FileLock`, `user_version` migrations |
| `src/secops_identity_sentinel/ledger/memory.py` | Ledger | Thread-safe in-memory metrics accumulator for fast telemetry lookups |
| `src/secops_identity_sentinel/mcp/__init__.py` | Protocol Server | Exports MCP stdio, SSE, auth, catalog, filters, and protocol modules |
| `src/secops_identity_sentinel/mcp/auth.py` | Security | UTF-8 `bytes` `hmac.compare_digest()` auth (Bearer, `X-API-Key`, `?apiKey=`) |
| `src/secops_identity_sentinel/mcp/catalog.py` | Protocol Server | `MCPHandler` registering 4 tools, 2 prompts, and 4 `secops://` resources |
| `src/secops_identity_sentinel/mcp/filters.py` | Security | `SensitiveQueryParamFilter` masking `?apiKey=***` in Uvicorn access logs |
| `src/secops_identity_sentinel/mcp/protocol.py` | Protocol Server | JSON-RPC 2.0 request/response models and `2024-11-05` protocol negotiation |
| `src/secops_identity_sentinel/mcp/sse.py` | Protocol Server | FastAPI + SSE server (`/v1/` routes, 10MB streaming guard, graceful shutdown) |
| `src/secops_identity_sentinel/mcp/stdio.py` | Protocol Server | Line-delimited JSON-RPC 2.0 stdio transport (10MB cap, `BrokenPipeError` defense) |
| `src/secops_identity_sentinel/reasoner/__init__.py` | Reasoner | Exports `MultiModelCascadeRelay`, clients, prompt compiler, and schema sanitizer |
| `src/secops_identity_sentinel/reasoner/cascade.py` | Orchestration | 3-tier resilient cascade (Gemini -> OpenRouter -> Deterministic Heuristics) |
| `src/secops_identity_sentinel/reasoner/client.py` | AI Client | Primary Gemini 3.8 Flash High client (`thinkingBudget=2048`, 8192 token cap) |
| `src/secops_identity_sentinel/reasoner/ingestion.py` | Ingestion | Bounded telemetry compaction ($< 4,000$ tokens per 50-resource batch) |
| `src/secops_identity_sentinel/reasoner/memory.py` | Safeguard | RAM ceiling watchdog dropping active LLM rounds before 2048MB limit |
| `src/secops_identity_sentinel/reasoner/openrouter.py` | AI Client | Secondary OpenAI-compatible client (Qwen 2.5 Coder 32B) with `<think>` stripping |
| `src/secops_identity_sentinel/reasoner/prompt_compiler.py` | PromptOps | Anti-injection compiler enclosing telemetry in `<untrusted_telemetry_data>` |
| `src/secops_identity_sentinel/reasoner/prompt_registry.py` | PromptOps | Hierarchical `PromptRegistry` composing system + domain prompt modules |
| `src/secops_identity_sentinel/reasoner/retry.py` | Resilience | Exponential backoff + jitter retry policy (`429`/`503`, `ReadError`, `RemoteProtocolError`) |
| `src/secops_identity_sentinel/reasoner/schema.py` | Schema Tool | OpenAPI 3.0 sanitizer (`$defs`, `$ref` cycle guard, `anyOf`, `allOf`, `const`, allowlist) |
| `src/secops_identity_sentinel/reasoner/tracker.py` | FinOps | Thread-safe `UsageTracker` enforcing token budget & UTC daily USD cost circuit breaker |
| `tests/` | Test Suite | 15 test modules covering schemas, reasoner, guardrails, heuristics, MCP, ledger, OTel |
| `docs/ARCHITECTURE.md` | Documentation | C4 diagrams, sequence flows, component architecture, and operational boundaries |
| `docs/TRD.md` / `PRD.md` / `URD.md` | Documentation | Technical, Product, and User Requirements Specifications |
| `docs/Cloud_Deployment_Guide.md` | Documentation | Turnkey deployment runbook for AWS ECS/EKS, Azure Container Apps/AKS, and Kubernetes |
| `docs/MONITORING_AND_OBSERVABILITY.md` | Documentation | Production telemetry runbook for Golden Signals, alerts, and dashboards |
| `docs/MANUAL_TESTING_GUIDE.md` | Runbook | Copy-pasteable PowerShell & Bash live verification commands and JSON test payloads |
| `docs/EPHEMERAL_LEDGER_ARCHITECTURE.md` | Documentation | Architecture guide for persistent ledger durability across ephemeral container hosts |
| `docs/SECURITY_ADVISORY.md` | Documentation | Security advisory covering query parameter key masking and ledger durability |
| `docs/AUDIT_REMEDIATION_LOG.md` | Audit Log | Post-audit remediation (R1–R5) & Section 3 FinOps Token & Cost Ledger |
| `deploy/` & `prompts/modules/` & `config/` | Ops / Data | Turnkey deploy scripts, K8s manifests, 6 prompt modules, `identity_catalog.json` |
