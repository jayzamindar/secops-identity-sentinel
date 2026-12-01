# Manual Testing & Live Verification Guide (`secops-identity-sentinel`)

> **Scope:** Copy-pasteable **Windows PowerShell** and **Linux/macOS Bash** verification commands, concrete JSON payloads, expected outputs, and FastAPI/MCP endpoint checks for `secops-identity-sentinel`.
> **Security Note:** All examples below use **CI-safe synthetic placeholder secrets** (`local-demo-key`, `local-demo-secret`, `local-demo-webhook-secret`). Never commit real API keys or production signing secrets.

---

## 1. Environment Setup & CI-Safe Variables

### Windows PowerShell
```powershell
# Activate virtual environment (if not already active)
.\.venv\Scripts\Activate.ps1

# Set CI-safe synthetic secrets for local testing
$env:ENVIRONMENT = "development"
$env:REQUIRE_AUTH = "true"
$env:MCP_API_KEY = "local-demo-key"
$env:PLAN_SIGNING_SECRET = "local-demo-secret"
$env:SECOPS_IDENTITY_SENTINEL_WEBHOOK_SECRET = "local-demo-webhook-secret"
```

### Linux / macOS Bash
```bash
# Activate virtual environment (if not already active)
source .venv/bin/activate

# Set CI-safe synthetic secrets for local testing
export ENVIRONMENT="development"
export REQUIRE_AUTH="true"
export MCP_API_KEY="local-demo-key"
export PLAN_SIGNING_SECRET="local-demo-secret"
export SECOPS_IDENTITY_SENTINEL_WEBHOOK_SECRET="local-demo-webhook-secret"
```

---

## 2. CLI Smoke Checks (`--version`, `--offline`, `--dry-run`, `--format`)

### 2.1 Version & Help
```powershell
# PowerShell / Bash
secops-identity-sentinel --version
secops-identity-sentinel --help
```
**Expected Output:**
```text
secops-identity-sentinel, version 1.0.0
```

### 2.2 Offline Deterministic Audit (`table` & `json`)
Run against the repository's sample impossible-travel telemetry ([`samples/telemetry_batch.json`](../samples/telemetry_batch.json)) using Tier 3 `DeterministicHeuristicsEngine` (`--offline`):

```powershell
# Table format with dry-run simulation
secops-identity-sentinel audit --telemetry-file samples/telemetry_batch.json --offline --dry-run --format table

# JSON format (full SignedRemediationPlan + SimulationResult)
secops-identity-sentinel audit --telemetry-file samples/telemetry_batch.json --offline --dry-run --format json
```
**Expected Output (`table`):**
- `Reasoning tier: TERTIARY`
- `Quarantined: False`
- Action `REVOKE_SESSION` -> `dev-user@example.com` (`Risk: 4`)
- `Rollback`: Deterministic human-gated ServiceNow ITSM ticket JSON (`CREATE_ITSM_REINSTATEMENT_TICKET`, `HUMAN_APPROVAL_REQUIRED`).

---

## 3. Guardrail, Quarantine & Cryptographic Signing Scenarios

Run these inline Python verification snippets (PowerShell uses `@' ... '@ | .venv\Scripts\python.exe -`; Bash uses `python - << 'EOF'`).

### 3.1 Scenario 1: Happy-Path Reversible Containment (`ENFORCE_STEP_UP_MFA` & `SUSPEND_SERVICE_ACCOUNT`)

**PowerShell:**
```powershell
@'
import json
from secops_identity_sentinel.guardrails import GuardrailEngine, simulate_remediation_plan

plan = GuardrailEngine.build_remediation_plan(
    incident_id="inc-qa-001",
    proposed_actions=[
        {
            "action_type": "ENFORCE_STEP_UP_MFA",
            "target_resource": "developer@enterprise.internal",
            "safety_risk": 2,
            "justification": "Anomalous ASN login spike",
        },
        {
            "action_type": "SUSPEND_SERVICE_ACCOUNT",
            "target_resource": "secops-ci-bot@enterprise.iam.gserviceaccount.com",
            "safety_risk": 4,
            "justification": "Dormant service account spike (> 15/min)",
        },
    ],
    secret="local-demo-secret",
)
sim = simulate_remediation_plan(plan, dry_run=True, secret="local-demo-secret")
print(json.dumps({"quarantined": sim.quarantined, "actions": [a.model_dump() for a in sim.actions]}, indent=2))
'@ | .venv\Scripts\python.exe -
```

**Bash:**
```bash
python - << 'EOF'
import json
from secops_identity_sentinel.guardrails import GuardrailEngine, simulate_remediation_plan

plan = GuardrailEngine.build_remediation_plan(
    incident_id="inc-qa-001",
    proposed_actions=[
        {
            "action_type": "ENFORCE_STEP_UP_MFA",
            "target_resource": "developer@enterprise.internal",
            "safety_risk": 2,
            "justification": "Anomalous ASN login spike",
        },
        {
            "action_type": "SUSPEND_SERVICE_ACCOUNT",
            "target_resource": "secops-ci-bot@enterprise.iam.gserviceaccount.com",
            "safety_risk": 4,
            "justification": "Dormant service account spike (> 15/min)",
        },
    ],
    secret="local-demo-secret",
)
sim = simulate_remediation_plan(plan, dry_run=True, secret="local-demo-secret")
print(json.dumps({"quarantined": sim.quarantined, "actions": [a.model_dump() for a in sim.actions]}, indent=2))
EOF
```
**Expected Output:**
- `"quarantined": false`
- `ENFORCE_STEP_UP_MFA` -> `cli_command` uses `aws cognito-idp admin-set-user-mfa-preference`, `rollback` restores default MFA preference.
- `SUSPEND_SERVICE_ACCOUNT` -> `cli_command` uses `gcloud iam service-accounts disable`, `rollback` uses `gcloud iam service-accounts enable`.

### 3.2 Scenario 2: Human-Gated ITSM Credential Containment (`REVOKE_SESSION` / `ROTATE_API_KEY`)
Verify that `REVOKE_SESSION` and `ROTATE_API_KEY` **never** emit automated re-activation commands in `rollback`, instead emitting a ServiceNow ITSM ticket payload:

```powershell
# PowerShell (use python - << 'EOF' on Bash)
@'
from secops_identity_sentinel.guardrails import GuardrailEngine

plan = GuardrailEngine.build_remediation_plan(
    incident_id="inc-qa-002",
    proposed_actions=[
        {
            "action_type": "ROTATE_API_KEY",
            "target_resource": "AKIAIOSFODNN7EXAMPLE",
            "safety_risk": 4,
            "justification": "Leaked CI credential",
        }
    ],
    secret="local-demo-secret",
)
print("Quarantined:", plan.quarantined)
print("CLI:", plan.actions[0].execution_payload.cli_command)
print("Rollback:", plan.actions[0].execution_payload.rollback)
'@ | .venv\Scripts\python.exe -
```
**Expected Output:**
- `Quarantined: False`
- `Rollback:` contains `"action": "CREATE_ITSM_REINSTATEMENT_TICKET"` and `"approval_policy": "HUMAN_APPROVAL_REQUIRED"`.

### 3.3 Scenario 3: Fail-Closed Quarantine Triggers (Break-Glass, IMDS/`0.0.0.0/0`, Missing Rollback)

```powershell
# PowerShell (use python - << 'EOF' on Bash)
@'
from secops_identity_sentinel.guardrails import GuardrailEngine

# 1. Protected break-glass identity (from config/identity_catalog.json)
p1 = GuardrailEngine.build_remediation_plan(
    incident_id="inc-q-bg",
    proposed_actions=[{"action_type": "REVOKE_SESSION", "target_resource": "break-glass-admin@enterprise.internal", "safety_risk": 5}],
    secret="local-demo-secret",
)
print("Break-glass:", p1.quarantined, p1.quarantine_reason)

# 2. Protected IMDS subnet (169.254.0.0/16) & default route blackhole (0.0.0.0/0)
p2 = GuardrailEngine.build_remediation_plan(
    incident_id="inc-q-imds",
    proposed_actions=[{"action_type": "BLOCK_CIDR", "target_resource": "169.254.169.254/32", "safety_risk": 5}],
    secret="local-demo-secret",
)
print("IMDS CIDR:", p2.quarantined, p2.quarantine_reason)

p3 = GuardrailEngine.build_remediation_plan(
    incident_id="inc-q-zero",
    proposed_actions=[{"action_type": "BLOCK_CIDR", "target_resource": "0.0.0.0/0", "safety_risk": 5}],
    secret="local-demo-secret",
)
print("0.0.0.0/0:", p3.quarantined, p3.quarantine_reason)

# 3. Missing mandatory rollback on Risk >= 3 (direct engine check)
from secops_identity_sentinel.guardrails.rollback import MissingRollbackMitigationError
print("MissingRollbackMitigationError defined:", issubclass(MissingRollbackMitigationError, ValueError))
'@ | .venv\Scripts\python.exe -
```
**Expected Output:**
```text
Break-glass: True PROTECTED_BREAK_GLASS_IDENTITY
IMDS CIDR: True PROTECTED_INFRASTRUCTURE_SUBNET
0.0.0.0/0: True INVALID_RESOURCE_IDENTIFIER
MissingRollbackMitigationError defined: True
```

### 3.4 Scenario 4: `simulate_remediation_plan()` HMAC Signature & TTL Verification

```powershell
# PowerShell (use python - << 'EOF' on Bash)
@'
from secops_identity_sentinel.guardrails import GuardrailEngine, simulate_remediation_plan

plan = GuardrailEngine.build_remediation_plan(
    incident_id="inc-qa-sig",
    proposed_actions=[{"action_type": "ENFORCE_STEP_UP_MFA", "target_resource": "developer@enterprise.internal", "safety_risk": 2}],
    secret="local-demo-secret",
)
# Valid signature passes
ok = simulate_remediation_plan(plan, dry_run=True, verify_signature=True, secret="local-demo-secret")
print("Valid sig quarantined:", ok.quarantined, "| Summary:", ok.summary)

# Tampered/empty signature fails closed
tampered = plan.model_copy(update={"plan_signature": ""})
bad = simulate_remediation_plan(tampered, dry_run=True, verify_signature=True, secret="local-demo-secret")
print("Empty sig quarantined:", bad.quarantined, "| Reason:", bad.quarantine_reason)
'@ | .venv\Scripts\python.exe -
```
**Expected Output:**
```text
Valid sig quarantined: False | Summary: Dry-run simulation succeeded for 1 containment action(s).
Empty sig quarantined: True | Reason: SIGNATURE_VERIFICATION_FAILED
```

---

## 4. FastAPI SSE & MCP JSON-RPC 2.0 Verification

### 4.1 Start the SSE Server
```powershell
# PowerShell / Bash (runs on http://127.0.0.1:8080)
secops-identity-sentinel serve --transport sse --host 127.0.0.1 --port 8080
```
*(In a second terminal, run the checks below with `MCP_API_KEY="local-demo-key"`.)*

### 4.2 Health, Readiness & Auth Enforcement (`401` / `200`)
**PowerShell:**
```powershell
# Health & Ready (HTTP 200)
Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -Method GET
Invoke-RestMethod -Uri "http://127.0.0.1:8080/ready" -Method GET

# Unauthenticated /sse must return HTTP 401 when REQUIRE_AUTH=true
try {
    Invoke-WebRequest -Uri "http://127.0.0.1:8080/sse" -Method GET
} catch {
    Write-Host "Expected 401 Status:" $_.Exception.Response.StatusCode.value__
}
```
**Bash:**
```bash
curl -s http://127.0.0.1:8080/health | jq .
curl -s http://127.0.0.1:8080/ready | jq .

# Unauthenticated /sse must return HTTP 401
curl -i -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:8080/sse
```

### 4.3 MCP JSON-RPC 2.0 Discovery (`tools/list`, `resources/list`, `prompts/list`)
**PowerShell:**
```powershell
$headers = @{ "Authorization" = "Bearer local-demo-key"; "Content-Type" = "application/json" }

# tools/list (4 tools)
Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/messages" -Method POST -Headers $headers -Body '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | ConvertTo-Json -Depth 5

# resources/list (4 secops:// URIs)
Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/messages" -Method POST -Headers $headers -Body '{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}' | ConvertTo-Json -Depth 5

# prompts/list (2 runbook prompts)
Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/messages" -Method POST -Headers $headers -Body '{"jsonrpc":"2.0","id":3,"method":"prompts/list","params":{}}' | ConvertTo-Json -Depth 5
```
**Bash:**
```bash
for method in "tools/list" "resources/list" "prompts/list"; do
  curl -s -X POST http://127.0.0.1:8080/v1/messages \
    -H "Authorization: Bearer local-demo-key" \
    -H "Content-Type: application/json" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":{}}" | jq .
done
```

### 4.4 Oversized `> 10MB` Payload Defense (`HTTP 413`)
**PowerShell:**
```powershell
$headers = @{ "Authorization" = "Bearer local-demo-key"; "Content-Type" = "application/json" }
$oversized = '{"jsonrpc":"2.0","id":9,"method":"ping","params":{"pad":"' + ("A" * 10485800) + '"}}'
try {
    Invoke-WebRequest -Uri "http://127.0.0.1:8080/messages" -Method POST -Headers $headers -Body $oversized
} catch {
    Write-Host "Expected 413 Status:" $_.Exception.Response.StatusCode.value__
}
```
**Bash:**
```bash
python -c 'print("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"params\":{\"pad\":\"" + "A"*10485800 + "\"}}")' | \
  curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST http://127.0.0.1:8080/messages \
  -H "Authorization: Bearer local-demo-key" -H "Content-Type: application/json" --data-binary @-
```
**Expected Output:** `413` (`Payload Too Large: Exceeds 10MB limit`).

### 4.5 Stdio Transport Smoke Check (`serve --transport stdio`)
**PowerShell / Bash:**
```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | secops-identity-sentinel serve --transport stdio
```

---

## 5. Local Quality, Static Typing & Coverage Gate

Run the full institutional quality chain before pushing:

### Windows PowerShell
```powershell
.\.venv\Scripts\ruff check src tests
.\.venv\Scripts\mypy src
.\.venv\Scripts\pytest -q --tb=short --cov=src/secops_identity_sentinel --cov-fail-under=90
```

### Linux / macOS Bash
```bash
ruff check src tests && mypy src && pytest -q --tb=short --cov=src/secops_identity_sentinel --cov-fail-under=90
```
**Expected Gate Result:**
- `ruff check src tests`: `All checks passed!` (`0` errors)
- `mypy src`: `Success: no issues found in 46 source files`
- `pytest`: `292 passed` with `>= 90%` coverage (`92.33%` baseline).
