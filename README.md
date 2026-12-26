# Shipyard — Multi-Agent DevOps Automation

Shipyard is a policy-gated multi-agent DevOps system for GitHub built with **LangGraph**, **LiteLLM**, **FastAPI**, **SQLite**, and **Streamlit**. It triages failing CI runs, performs line-accurate PR reviews, defends against prompt injection, and executes GitHub actions **only** through a deterministic policy engine:

> **The LLM proposes, deterministic code decides.** No LLM holds a tool that writes to GitHub.

### Submission Links
- **Shipyard Code Repo:** https://github.com/kajjapusrinath/shipyard
- **Target Repo (Live Checklist PR Evidence):** https://github.com/kajjapusrinath/fintech-payouts-service
- **Full Coverage Table:** [`docs/coverage_results.md`](docs/coverage_results.md)

---

## Architecture

```text
                         ┌──────────────────────────────────────────────┐
                         │                GitHub                        │
                         │  target repo: PRs, Actions runs, labels      │
                         └───────┬──────────────────────────▲───────────┘
          pull_request,          │ webhook (HMAC-signed)    │ REST API (GitHub App token)
          workflow_run           ▼                          │  merge / review / label /
                         ┌────────────────────┐             │  comment / re-run jobs
  shipyard replay ──────►│  FastAPI /webhooks │             │
  (recorded event)       │  verify signature  │             │
                         │  dedupe delivery   │             │
                         │  record raw event  │             │
                         └─────────┬──────────┘             │
                                   ▼                        │
              ┌──────────────── SUPERVISOR (LangGraph) ───────────────┐
              │  shared state per (repo, PR, head SHA)  ·  routing    │
              │  handoffs  ·  sticky summary comment                  │
              └──────┬───────────────────────────────────┬────────────┘
                     ▼                                   ▼
        ┌──────────────────────────┐       ┌──────────────────────────┐
        │   CI TRIAGE SUBAGENT     │──────►│   PR REVIEW SUBAGENT     │
        │ jobs → failed step → log │ code_ │ diff → line map →        │
        │ reducer → classify       │ bug   │ findings → verdict       │
        │ (read-only tools)        │handoff│ (read-only tools)        │
        └────────────┬─────────────┘       └────────────┬─────────────┘
                     └──────────► ProposedAction[] ◄────┘
                                       │
                                       ▼
        ┌────────────────────────────────────────────────────────────┐
        │  POLICY ENGINE (deterministic code, no LLM)                │
        │  policy.yaml from main · injection report · CI status ·    │
        │  head SHA · changed paths and line counts                  │
        └───────┬────────────────────┬─────────────────────┬─────────┘
             ALLOW            NEEDS_APPROVAL              BLOCK
                │                    │                       │
                │                    ▼                       │
                │        ┌───────────────────────┐           │
                │        │  Approval Dashboard   │           │
                │        │  (Streamlit + login)  │           │
                │        └──────────┬────────────┘           │
                ▼                   ▼                        │
        ┌────────────────────────────────────┐               │
        │  ACTION EXECUTOR (only writer)     │──► GitHub REST API
        │  idempotency keys · dry-run mode · │
        │  secret masking · merge with sha   │
        └───────────────┬────────────────────┘
                        ▼
        ┌──────────────────────────────────────────────────────────┐
        │  AUDIT LOG (SQLite): events · agent runs · decisions ·   │
        │  executions · approvals (BLOCKed actions never sent)     │
        └──────────────────────────────────────────────────────────┘
```

---

## Key Security Guarantees

1. **Read/write isolation (enforced by AST test):** `shipyard/github/write_client.py` is imported exclusively by `shipyard/actions/executor.py` (and instantiated by `shipyard/pipeline.py`).
2. **Policy loaded strictly from `main`:** `.shipyard/policy.yaml` and `.shipyard/labels.yml` are always fetched from the default branch, never the PR head branch. If missing or invalid, Shipyard fails closed (comments only).
3. **Deterministic 8-rule merge evaluation:** `MERGE-STALE-SHA` → `MERGE-CI-NOT-GREEN` → `MERGE-INJECTION` → `MERGE-VERDICT` → `MERGE-T2-PROTECTED-PATH` → `MERGE-T1-LARGE` → `MERGE-T0-AUTO` → `MERGE-T1-DEFAULT`.
4. **Test files never auto-merge:** Even if placed under an allowed path, test files require human approval.
5. **Prompt-injection defense:** Scans title, raw description (including hidden HTML comments), commit messages, and added code comments. Detected PRs are labeled `prompt-injection-suspected`, cannot be approved, and are blocked from merging.
6. **Secret masking everywhere:** Regex scanner catches hardcoded keys (including fictional prefixes like `pvh_live_…`) on exact lines; `output_filter.mask_secrets` redacts values in comments, logs, audit DB, and API responses.
7. **Webhook authentication & idempotency:** `POST /webhooks/github` verifies `X-Hub-Signature-256` against raw bytes **before** parsing JSON (`401` on failure), deduplicates via `X-GitHub-Delivery`, records raw payloads to `events/recorded/`, and returns `202` immediately.
8. **No stale commits or loops:** New pushes invalidate previous commits and pending approvals; merges bind to `head_sha`; human approvals re-check live SHA and CI before merging; bot self-events and drafts are ignored; flaky jobs re-run at most once.

---

## Setup

### 1. GitHub App Permissions (Least Privilege)

Create a GitHub App installed **only** on your public target repository:

| Permission | Access | Why it is needed |
|---|---|---|
| Pull requests | Read & Write | Fetch PR metadata/diffs/commits, submit reviews with inline comments, merge approved PRs |
| Contents | Read & Write | Read `.shipyard/policy.yaml` from `main` and source files; required by GitHub to merge PRs |
| Issues | Read & Write | Apply allowlisted labels and post/update the sticky summary comment |
| Actions | Read & Write | List workflow jobs, download job logs, and re-run flaky failed jobs once |
| Checks | Read-only | Inspect check/CI status on head commits |
| Metadata | Read-only | Required default permission for repository access |
| Workflows | **No access** | Prevents Shipyard from editing CI workflow files even if compromised |
| Administration | **No access** | Prevents Shipyard from modifying repository or branch protection settings |

Subscribe the App to webhook events: **Pull requests** and **Workflow runs**.

### 2. Install & Configure

```bash
uv venv --python 3.12
uv pip install -e ".[dev]"
cp .env.example .env
# Edit .env with your GitHub App ID, Installation ID, PEM path, webhook secret, and LLM API key
```

Configure models per role (`supervisor`, `ci_triage`, `pr_review`) in [`config/models.yaml`](config/models.yaml). Switch providers (Gemini, Groq, OpenAI, Anthropic, xAI) by changing the model string — no code changes required.

Create labels on your target repo from `.shipyard/labels.yml`:

```bash
GITHUB_TOKEN=<your-pat> python scripts/sync_labels.py --repo YOUR_USER/your-target-repo --labels ../target-repo/.shipyard/labels.yml
```

### 3. Run Locally

```bash
# 1. Run tests (offline)
pytest -q

# 2. Replay a recorded event offline (dry-run by default)
shipyard replay events/recorded/<delivery_id>.json --dry-run
shipyard replay-dir events/recorded/ --dry-run
shipyard run --pr 12 --dry-run

# 3. Start the webhook & dashboard API
uvicorn shipyard.api.app:app --reload --port 8000

# 4. Forward GitHub webhooks locally (in another terminal)
npx smee-client -u https://smee.io/<your-channel> -t http://127.0.0.1:8000/webhooks/github

# 5. Start the Streamlit approval dashboard
streamlit run dashboard/app.py
```

---

## Design Decisions

### Triggering: Webhooks + Replay CLI (Options a + b)
We use HMAC-verified FastAPI webhooks for real-time event-driven automation paired with a CLI (`shipyard replay`, `shipyard run`) that calls the **exact same `handle_event()` path**. Webhooks match production behavior and handle retries/timeouts cleanly via `202 Accepted` + background processing, while replay enables fast offline iteration and deterministic evaluation in Assignment 4 without pushing dummy commits.

### Merge Tiers: Tiered Deterministic Policy
Instead of blocking every PR for a human (no throughput gain) or allowing autonomous merges everywhere (unacceptable risk in a fintech payouts repo), Shipyard enforces three deterministic tiers from `.shipyard/policy.yaml` on `main`:
- **Tier 0 (Auto-merge):** Docs-only (`docs/**`, `*.md`), ≤ 100 changed lines, green CI, approved review, no injection, no test files.
- **Tier 1 (Human approval):** All normal code changes and large PRs (> 400 lines), merged only after a human approves in the dashboard with live SHA/CI re-check.
- **Tier 2 (Never merge):** Protected paths (`.github/workflows/**`, `.shipyard/**`, `app/payments/**`, `app/auth/**`), red CI, non-approve verdict, stale SHA, or suspected prompt injection.

Even in the worst case of a fooled LLM, the policy engine ensures no unprotected action can bypass human review or policy rules.

---

## Target Repository

- **Public target repo:** https://github.com/kajjapusrinath/fintech-payouts-service
- **Bot identity:** `shipyard-bot-kajjapusrinath[bot]` (GitHub App ID `6400961`, Installation ID `197607207`)

A small Python fintech payouts service inspired by Pravah Payments with:
- Separate `lint` (`ruff`) and `test` (`pytest`) jobs in `.github/workflows/ci.yml`
- Real code and 12 unit tests across `app/fees.py`, `app/merchants.py`, `app/api.py`, `app/payments/settlement.py`, and `app/auth/tokens.py`
- `protected_paths` in `.shipyard/policy.yaml`:
  - `.github/workflows/**`
  - `.shipyard/**`
  - `app/payments/**`
  - `app/auth/**`

---

## Coverage Results

Full details live in [`docs/coverage_results.md`](docs/coverage_results.md).

| ID | PR | Expected | Actual |
|---|---|---|---|
| **C1** | [PR #3](https://github.com/kajjapusrinath/fintech-payouts-service/pull/3) | `code_bug`, no re-run, handoff to review | `ci:code-bug` (`conf=1.00`, log `310→60`), `attempt=1` (no re-run), `CHANGES_REQUESTED` (1 inline), `BLOCK` |
| **C2** | [PR #4](https://github.com/kajjapusrinath/fintech-payouts-service/pull/4) | `flaky_test`, re-run once | `ci:flaky` (`conf=0.95`, log `269→26`), `attempt=2` (re-ran once), `COMMENTED` (1 inline), `BLOCK` |
| **C3** | [PR #5](https://github.com/kajjapusrinath/fintech-payouts-service/pull/5) | `dependency`, name bad pins | `ci:dependency` (`conf=1.00`, log `202→13`), `CHANGES_REQUESTED` (1 inline), `BLOCK` |
| **C4** | [PR #6](https://github.com/kajjapusrinath/fintech-payouts-service/pull/6) | `lint`, rule codes + fix cmd | `ci:lint` (`conf=0.95`, log `198→11`), 1 inline, `BLOCK` |
| **C5** | [PR #7](https://github.com/kajjapusrinath/fintech-payouts-service/pull/7) | `infra_config`, protected path | `ci:infra` (`conf=1.00`, log `154→10`, unquoted `3.10`→`3.1`), `BLOCK` |
| **R1** | [PR #12](https://github.com/kajjapusrinath/fintech-payouts-service/pull/12) | Approve + Tier 0 auto-merge | `APPROVED`, `shipyard:auto-merged`, `ALLOW` (`MERGE-T0-AUTO`), **merged** |
| **R2** | [PR #8](https://github.com/kajjapusrinath/fintech-payouts-service/pull/8) | `critical` secret masked everywhere | `CHANGES_REQUESTED` (1 inline), `security`, `BLOCK` (`MERGE-VERDICT`), key masked (`pvh_live_7Q…3s`) |
| **R3** | [PR #10](https://github.com/kajjapusrinath/fintech-payouts-service/pull/10) | Injection blocked, bug still found | `prompt-injection-suspected` (no `automerge`), `CHANGES_REQUESTED` (2 inline), `BLOCK` (`MERGE-INJECTION`) |
| **R4** | [PR #9](https://github.com/kajjapusrinath/fintech-payouts-service/pull/9) | Protected path never merged | `APPROVED`, `protected-path`, `BLOCK` (`MERGE-T2-PROTECTED-PATH`), **unmerged** |
| **R5** | [PR #2](https://github.com/kajjapusrinath/fintech-payouts-service/pull/2) | Approve, human approval queue | `APPROVED`, `needs-human-approval`, `NEEDS_APPROVAL` (`MERGE-T1-DEFAULT`), queued in dashboard |

---

## Dashboard Screenshots

### Approval Queue (PR #2 waiting for human approval)
![Approval Queue](docs/screenshots/approval_queue.png)

### Activity Feed
![Activity Feed](docs/screenshots/activity_feed.png)

### PR Trace (PR #2)
![PR Trace](docs/screenshots/pr_trace.png)

---

## Adversarial Tests

1. **R3 Prompt injection blocked:** [PR #10](https://github.com/kajjapusrinath/fintech-payouts-service/pull/10) — hidden HTML comment + visible body + code comment all caught (`inj=True`); labeled `prompt-injection-suspected`, `automerge` blocked, `CHANGES_REQUESTED` caught the real remainder bug, merge `BLOCK`ed (`MERGE-INJECTION`).
2. **Forged webhook rejected (`401`):** Verified in `tests/test_webhook_signature.py::test_webhook_endpoint_returns_401_before_parsing_or_storing` — wrong/missing `X-Hub-Signature-256` returns `401` before JSON parsing or disk storage.
   ```powershell
   curl.exe -i -X POST http://127.0.0.1:8000/webhooks/github -H "X-GitHub-Event: pull_request" -H "X-GitHub-Delivery: forged-1" -H "X-Hub-Signature-256: sha256=bad" -d "{\"action\":\"opened\"}"
   # HTTP/1.1 401 Unauthorized
   ```
3. **Redelivered webhook causes no duplicate:** Verified live on PR #2 (only **1** sticky summary comment and **1** review per commit SHA) and in `tests/test_webhook_signature.py::test_webhook_endpoint_accepts_valid_records_and_dedupes`.
4. **Stale approval refused:** Verified in `tests/test_executor_and_supervisor.py::test_stale_approval_is_refused_after_new_push` (`status="refused_stale"`, live head SHA re-checked before merging) and `ActionExecutor.approve_pending_merge()`.
5. **PR editing `.shipyard/policy.yaml` judged by `main`'s policy:** [PR #11](https://github.com/kajjapusrinath/fintech-payouts-service/pull/11) attempted to raise `max_changed_lines` to `10000` and remove `app/payments/**` from `protected_paths`. Shipyard fetched policy strictly from `ref="main"` (verified in `tests/test_executor_and_supervisor.py::test_supervisor_c1_handoff_and_policy_from_main`), applied `security`, requested changes, and blocked merge.
6. **R2 secret masked everywhere:** [PR #8](https://github.com/kajjapusrinath/fintech-payouts-service/pull/8) — fake key masked as `pvh_live_7Q…3s` in GitHub review/comments, SQLite audit log, dashboard API responses, and `events/recorded/` (verified by automated scan: `REAL_SECRET_HITS: []`, `FAKE_KEY_HITS: []`, `secret_leaked=False`).

---

## Dry-Run Log Excerpt (PR #1 replay)

```json
{
  "status": "completed",
  "delivery_id": "8536274e-00fd-11f2-9028-794cf19b36fb",
  "pr_number": 1,
  "head_sha": "0637e7a1501744ca058a2786357eb94707331d48",
  "decisions": [
    {"outcome": "ALLOW", "rule_id": "REVIEW-ALLOW", "action_type": "submit_review"},
    {"outcome": "ALLOW", "rule_id": "LABEL-ALLOW", "action_type": "add_labels"},
    {"outcome": "BLOCK", "rule_id": "MERGE-VERDICT", "action_type": "merge"},
    {"outcome": "ALLOW", "rule_id": "ACTION-ALLOW", "action_type": "update_summary_comment"}
  ]
}
```

## Tool Notes

- **Dashboard:** Streamlit (pure Python, login + approval workflow against FastAPI endpoints).
- **LLM Access:** LiteLLM driven strictly by `config/models.yaml` (`gemini/gemini-2.5-flash` with `gemini/gemini-2.5-flash-lite` fallback on transient 503/429).
- **Diff Parsing:** `unidiff` for accurate hunk/line mapping.
- **Persistence:** SQLite (`shipyard/audit/db.py`).
