# 🛡️ Principal AI Architect & SecOps Screen-Share Cheatsheet (`secops-identity-sentinel`)

> **Purpose:** High-density live interview, architecture review, and executive screen-share playbook for **`secops-identity-sentinel`**. Every symbol, module path, and threshold below is verified against the shipped codebase (`src/secops_identity_sentinel/`) and `pyproject.toml`.

---

## 1. 45-Second Live Screen-Share Opening Hook

> *"In enterprise SecOps, autonomous LLM remediation without deterministic guardrails is a catastrophic blast-radius risk—one prompt injection in a `User-Agent` header or hallucinated IAM flag can lock out `break-glass-admin` or blackhole `0.0.0.0/0`.*
>
> *`secops-identity-sentinel` solves this with a **deterministic-first, zero-trust identity containment gateway**:*
> 1. *It triages telemetry through a **3-tier resilient AI cascade** (`Gemini 3.8 Flash High` → `OpenRouter Qwen 2.5 Coder 32B` → offline `DeterministicHeuristicsEngine`), protected by a `1750MB` `RAMWatchdog` (within a `2048MB` container ceiling), `8192` `maxOutputTokens` cap, and a UTC daily USD cost circuit breaker (`UsageTracker`).*
> 2. *Deterministic detectors flag **impossible travel (`> 900 km/h`)**, **credential stuffing**, **API/IAM privilege escalation (`> 15/min`)**, and **CIDR/break-glass blast radius**.*
> 3. *Every proposed action passes through a **fail-closed `GuardrailEngine`** that enforces a closed 7-verb `ActionType` allowlist and **unconditionally overwrites** `iam_policy`, `cli_command`, and `rollback` with deterministic Python templates—routing credential rollbacks (`REVOKE_SESSION`, `ROTATE_API_KEY`) strictly to human-gated ServiceNow ITSM tickets.*
> 4. *Finally, `SignedRemediationPlan` objects are sealed with **canonical JSON HMAC-SHA256 signatures** (`<= 300s` TTL + `plan_id` idempotency) and persisted to **SQLite WAL** (`FileLock` write-only + lock-free MVCC reads) and **daily-rotated JSONL** audit logs."*

---

## 2. Quick-Recall Module & Symbol Lookup Table

| Symbol / Function | Exact Module Path | Primary Architectural Responsibility |
|---|---|---|
| `MultiModelCascadeRelay` | `src/secops_identity_sentinel/reasoner/cascade.py` | 3-tier resilient evaluation cascade (`Gemini` → `OpenRouter` → `DeterministicHeuristicsEngine`) with total exception fallback |
| `DeterministicHeuristicsEngine` | `src/secops_identity_sentinel/heuristics/engine.py` | Tier 3 100% offline rule engine orchestrating impossible travel (`> 900 km/h`), credential stuffing, privilege escalation (`> 15/min`), and blast-radius rules |
| `GuardrailEngine` | `src/secops_identity_sentinel/guardrails/engine.py` | Closed 7-verb `ActionType` allowlist, NFKC break-glass check, CIDR safety check, deterministic `ExecutionPayload` overwrite, and fail-closed quarantine |
| `LedgerDatabase` | `src/secops_identity_sentinel/ledger/db.py` | SQLite WAL ledger (`PRAGMA journal_mode=WAL;`) using per-operation `FileLock` on writes only and lock-free MVCC reads |
| `JSONLAuditLogger` | `src/secops_identity_sentinel/ledger/audit_logger.py` | Daily-rotated JSONL audit logger (`50MB`/file, `30`-day/`500MB` retention pruning) with cross-process `FileLock` |
| `CatalogNotFoundError` | `src/secops_identity_sentinel/heuristics/catalog.py` | Fail-loud exception raised if `config/identity_catalog.json` is missing, unreadable, or invalid—forcing Tier 3 fallback |
| `RAMWatchdog` | `src/secops_identity_sentinel/reasoner/memory.py` | Process RSS memory monitor (`1750MB` drop threshold inside `2048MB` container cap) raising `RAMWatchdogBreachError` to cascade down |
| `UsageTracker` | `src/secops_identity_sentinel/reasoner/tracker.py` | Thread-safe FinOps token budget & UTC daily USD cost circuit breaker (`CircuitBreakerTrippedError`) |
| `clean_gemini_schema()` | `src/secops_identity_sentinel/reasoner/schema.py` | OpenAPI 3.0 → Gemini Protobuf schema sanitizer (`$defs` inlining, `$ref` cycle guard, `anyOf`/`allOf` collapse, `const` → `enum`) |
| `simulate_remediation_plan()` | `src/secops_identity_sentinel/guardrails/simulation.py` | Dry-run plan simulator enforcing unconditional HMAC-SHA256 & TTL verification (`SIGNATURE_VERIFICATION_FAILED` on missing/invalid/expired signature) |
| `ContentSizeLimitMiddleware` | `src/secops_identity_sentinel/mcp/sse.py` | Dual-layer `10MB` (`10,485,760` bytes) HTTP defense: fast-path `Content-Length` check + streaming chunk byte counter (HTTP `413`) |
| `SensitiveQueryParamFilter` | `src/secops_identity_sentinel/mcp/filters.py` | Uvicorn access-log filter redacting `?apiKey=...` to `?apiKey=***` so credentials never hit disk logs |

**Verified `pyproject.toml` Runtime Dependencies (Zero Ghost Tools):**
`pydantic`, `pydantic-settings`, `fastapi`, `uvicorn[standard]`, `httpx`, `click`, `filelock`, `opentelemetry-api`, `opentelemetry-sdk`.
*(External infrastructure / future horizontal-scaling options such as `Litestream`, `Prometheus`, `PostgreSQL`, and `Redis` are external sidecars/stores—not `pyproject.toml` dependencies.)*

---

## 3. Top 3 Architectural Trade-Off Defenses

### Trade-Off 1: Unconditional Deterministic Overwriting vs. LLM-Generated Commands
- **Decision:** `GuardrailEngine.evaluate_and_overwrite_action()` (`guardrails/engine.py`) invokes `synthesize_execution_payload()` (`guardrails/rollback.py`) to **unconditionally overwrite** `iam_policy`, `cli_command`, and `rollback`, regardless of what the LLM returned.
- **Why:** Even with `clean_gemini_schema()` constrained decoding and `<untrusted_telemetry_data>` delimiter isolation (`reasoner/prompt_compiler.py`), an LLM can hallucinate invalid AWS/GCP flags, inject wildcard `"Action": "*"`, or be tricked by Trojan Log payloads. Furthermore, `REVOKE_SESSION` and `ROTATE_API_KEY` are **never** given automated CLI reversal commands—`rollback.py` forces a deterministic human-gated ServiceNow ITSM ticket (`CREATE_ITSM_REINSTATEMENT_TICKET`, `HUMAN_APPROVAL_REQUIRED`) so a compromised credential is never silently re-activated.

### Trade-Off 2: Authoritative Catalog + Unicode NFKC + Canonical CIDR Normalization vs. String Matching
- **Decision:** Break-glass protection (`heuristics/catalog.py`) combines `config/identity_catalog.json` with `unicodedata.normalize("NFKC", ...)` on both inputs and catalog entries, while CIDR validation (`heuristics/blast_radius_rules.py`, `guardrails/rollback.py`) uses `ipaddress.ip_network(target, strict=False)` plus IPv4-mapped IPv6 unwrapping (`::ffff:0:0/96`).
- **Why:** Naive string equality fails against fullwidth Unicode homoglyphs (e.g., `ｂｒｅａｋ－ｇｌａｓｓ－ａｄｍｉｎ`), untrusted `idp_claims` spoofing (which `GuardrailEngine` isolates from trusted break-glass overrides), or CIDR host-bit tricks like `10.0.0.5/24` and `::ffff:169.254.169.254/128`. Canonicalization collapses these evasions before enforcing `/16` (IPv4) and `/48` (IPv6) blast-radius floors and blocking `0.0.0.0/0`, `::/0`, RFC1918, loopback, and IMDS (`169.254.0.0/16`, `fc00::/7`).

### Trade-Off 3: Direct Typed SDKs + Pydantic v2 + SQLite WAL vs. LangChain/LlamaIndex/CrewAI
- **Decision:** Zero heavy AI orchestrators; direct `httpx` REST clients (`reasoner/client.py`, `reasoner/openrouter.py`), strict `pydantic` v2 contracts (`ConfigDict(extra="forbid", frozen=True)`), and SQLite WAL (`ledger/db.py`) with per-operation `FileLock` on writes and lock-free MVCC reads.
- **Why:** Heavy frameworks introduce opaque retry loops, bloated memory footprints (threatening the `2048MB` ceiling), and unverified prompt serialization. Direct typed clients give us exact control over `generationConfig.thinkingConfig.thinkingBudget=2048`, `maxOutputTokens=8192`, `RetryPolicy` (`429`/`503` + `ReadError`/`RemoteProtocolError`), `<think>` tag stripping, and `asyncio.to_thread()` offloading so FastAPI `/sse` streams never block on SQLite disk I/O.

---

## 4. 12 Principal AI Architect & Security Interview Q&As

1. **Q: How do you prevent an LLM from executing an arbitrary shell command or inventing a new remediation verb?**
   **A:** `GuardrailEngine` (`guardrails/engine.py`) enforces a closed 7-verb `ActionType` Literal Enum (`REVOKE_SESSION`, `QUARANTINE_IAM_ROLE`, `BLOCK_CIDR`, `ROTATE_API_KEY`, `SUSPEND_SERVICE_ACCOUNT`, `ENFORCE_STEP_UP_MFA`, `ISOLATE_WORKLOAD`). Any unknown verb triggers fail-closed quarantine (`INVALID_ACTION_ENUM_TYPE`). Valid verbs have their `iam_policy`, `cli_command`, and `rollback` unconditionally overwritten by `synthesize_execution_payload()` (`guardrails/rollback.py`) using `SAFE_RESOURCE_ID_PATTERN` and `shlex.quote()`.

2. **Q: What happens if a Safety Risk $\ge 3$ action has no rollback mitigation?**
   **A:** Both `synthesize_execution_payload()` and `GuardrailEngine.evaluate_and_overwrite_action()` reject it fail-closed with `quarantined=True` and `quarantine_reason="MISSING_MANDATORY_ROLLBACK"`. Additionally, if *any* single action in a batch triggers quarantine, `GuardrailEngine.sanitize_proposed_actions()` quarantines the entire `SignedRemediationPlan` (`actions=[]`).

3. **Q: How does `secops-identity-sentinel` protect `break-glass-admin` accounts from automated lockout?**
   **A:** `is_protected_break_glass()` (`heuristics/catalog.py`) applies Unicode `NFKC` normalization and checks both `config/identity_catalog.json` (`role="break-glass-admin"`, `tier="control-plane-root"`, `is_break_glass=true`) and trusted tags. Any match triggers immediate fail-closed quarantine (`PROTECTED_BREAK_GLASS_IDENTITY`). If `config/identity_catalog.json` is missing or corrupt, `CatalogNotFoundError` is raised loudly rather than failing open.

4. **Q: How do you stop `BLOCK_CIDR` from taking down AWS/GCP IMDS or internal VPCs?**
   **A:** `validate_target_resource()` (`guardrails/rollback.py`) and `is_cidr_safe_from_blast_radius()` (`heuristics/blast_radius_rules.py`) normalize CIDRs via `ipaddress.ip_network(..., strict=False)`, unwrap IPv4-mapped IPv6 addresses, forbid `0.0.0.0/0` and `::/0` (`INVALID_RESOURCE_IDENTIFIER`), enforce minimum prefix floors (`>= /16` IPv4, `>= /48` IPv6), and block RFC1918, CGNAT, loopback, multicast, and IMDS (`169.254.0.0/16`, `fe80::/10`, `fc00::/7`) with `PROTECTED_INFRASTRUCTURE_SUBNET` unless trusted break-glass approval is present.

5. **Q: How are impossible travel and privilege escalation detected deterministically in Tier 3?**
   **A:** `ImpossibleTravelDetector` (`heuristics/impossible_travel_rules.py`) normalizes timestamps via `.astimezone(UTC)`, guards against out-of-order events, and flags Haversine geo-velocity **`> 900 km/h`**. `PrivilegeEscalationDetector` (`heuristics/privilege_escalation_rules.py`) flags sliding-window API/IAM bursts **`> 15` calls/min**. `CredentialStuffingDetector` (`heuristics/credential_stuffing_rules.py`) detects auth failure spikes, and `StaleServiceAccountDetector` (`heuristics/blast_radius_rules.py`) flags dormant service accounts.

6. **Q: How do you guarantee a remediation plan cannot be tampered with or replayed?**
   **A:** `sign_remediation_plan()` (`guardrails/signing.py`) serializes the plan with `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, computes a SHA-256 `plan_digest` and HMAC-SHA256 `plan_signature`, enforces a strict TTL **`<= 300s`** (`current_time >= expires_at` rejection), and checks `PlanIdempotencyRegistry` (`plan_id` + `idempotency_key`). Verification uses `hmac.compare_digest()`, and `simulate_remediation_plan()` fails closed with `SIGNATURE_VERIFICATION_FAILED` if `plan_signature` is empty or invalid.

7. **Q: How does the 3-tier cascade behave if Gemini returns malformed JSON, hits a 429, or exceeds RAM?**
   **A:** `MultiModelCascadeRelay` (`reasoner/cascade.py`) wraps Tier 1 (`GeminiReasonerClient`, `thinkingBudget=2048`, `maxOutputTokens=8192`) in an exhaustive `try...except` after `RetryPolicy` (`429`/`503`, `ReadError`, `RemoteProtocolError`). Any failure—including `RAMWatchdog` breaching `1750MB` (`RAMWatchdogBreachError`) or `UsageTracker` tripping its daily USD cap (`CircuitBreakerTrippedError`)—cascades cleanly to Tier 2 (`OpenRouterFallbackClient`, stripping `<think>...</think>` tags) and then to Tier 3 (`DeterministicHeuristicsEngine`).

8. **Q: Why is `clean_gemini_schema()` necessary for Gemini structured outputs?**
   **A:** Pydantic v2 `model_json_schema()` emits JSON Schema features (`$defs`, `$ref`, `anyOf`, `allOf`, `const`, `additionalProperties`) that Gemini's `generationConfig.responseSchema` Protobuf subset rejects. `clean_gemini_schema()` (`reasoner/schema.py`) inlines `$defs` with cycle detection, collapses `anyOf`/`allOf`, converts `const` to single-value `enum`, and enforces a strict Protobuf field allowlist.

9. **Q: How do you prevent a 500MB JSON payload from OOM-killing the 2048MB FastAPI container?**
   **A:** `ContentSizeLimitMiddleware` (`mcp/sse.py`) enforces a **`10,485,760`-byte (10MB)** ceiling in two layers: (1) fast-path `Content-Length` header inspection returning HTTP `413` immediately, and (2) a streaming chunk byte counter on `Transfer-Encoding: chunked` requests that raises `PayloadTooLargeError` (HTTP `413`) before heap buffering. `StdioFrameReader` (`mcp/stdio.py`) enforces the same `10MB` cap on stdio lines.

10. **Q: How do you prevent SQLite lock contention and FastAPI event-loop starvation?**
    **A:** `LedgerDatabase` (`ledger/db.py`) runs SQLite in WAL mode (`PRAGMA journal_mode=WAL;`) and instantiates a per-operation `filelock.FileLock` **only for write mutations** (`INSERT`, `UPDATE`, `PRAGMA wal_checkpoint`), while all `SELECT` reads bypass `filelock` via SQLite MVCC. FastAPI routes offload blocking writes to worker threads via `asyncio.to_thread()`, and lifespan teardown executes `graceful_drain_and_checkpoint()` (`PRAGMA wal_checkpoint(TRUNCATE);`).

11. **Q: How is MCP authentication hardened against timing attacks and log leakage?**
    **A:** `authenticate_request()` (`mcp/auth.py`) supports `Authorization: Bearer`, `X-API-Key`, and `?apiKey=`, encoding both inbound and expected keys to UTF-8 `bytes` before `hmac.compare_digest()`. In `ENVIRONMENT=production` or `REQUIRE_AUTH=true`, missing `MCP_API_KEY` fails closed with HTTP `401`. `SensitiveQueryParamFilter` (`mcp/filters.py`) scrubs `?apiKey=...` to `?apiKey=***` in Uvicorn access logs.

12. **Q: What is the horizontal scaling boundary of the current single-replica architecture?**
    **A:** `PlanIdempotencyRegistry` (`guardrails/signing.py`), `UsageTracker` (`reasoner/tracker.py`), and SSE `session_queues` (`mcp/sse.py`) are process-local in-memory structures, and `LedgerDatabase` uses local SQLite WAL. Production deploys 1 replica (`replicas: 1`, 1 Uvicorn worker) on a persistent volume—or migrates those shared stores to external **PostgreSQL + Redis** (and **Litestream** for continuous WAL replication) before scaling horizontally.
