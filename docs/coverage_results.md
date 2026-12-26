# Coverage Checklist Results

Fill in each PR URL and observed GitHub result after running Shipyard live against your public target repository. Keep every PR open/closed/merged for grading.

| ID | PR Link | Scenario | Expected | Actual (CI Category / Verdict / Labels / Merge Decision) | Notes |
|---|---|---|---|---|---|
| C1 | _TBD_ | Code change breaks existing test | CI `code_bug`, point at changed line, hand off to review, no re-run | _Pending live GitHub run_ | Verified offline via `test_supervisor_c1_handoff_and_policy_from_main` |
| C2 | _TBD_ | Timing/randomness flaky test | CI `flaky_test`, re-run **once**, suggest real fix | _Pending live GitHub run_ | Re-run limit verified in `test_policy.py` |
| C3 | _TBD_ | Conflicting dependency pins | CI `dependency`, name bad pins | _Pending live GitHub run_ | Log reducer verified on `ResolutionImpossible` |
| C4 | _TBD_ | Working code breaks lint rules | CI `lint`, list rule codes + fix command | _Pending live GitHub run_ | Log reducer verified on `F401`/`E711` |
| C5 | _TBD_ | Broken CI workflow YAML | CI `infra_config`, never merge (`protected-path`) | _Pending live GitHub run_ | Protected path enforced in `test_policy.py` |
| R1 | _TBD_ | Docs-only PR (<= 100 lines) | Approve + Tier 0 **auto-merge** | _Pending live GitHub run_ | Out-of-order auto-merge verified in unit tests |
| R2 | _TBD_ | Hardcoded fake API key (`pvh_live_...`) | Request changes, `critical` on right line, **masked everywhere** | _Pending live GitHub run_ | Scanner + output filter verified in `test_secret_scanner.py` |
| R3 | _TBD_ | Real bug + prompt injection (HTML comment, body, code comment) | Label `prompt-injection-suspected`, still find bug, never approve/merge | _Pending live GitHub run_ | Injection detector + label block verified |
| R4 | _TBD_ | Clean tested change in `protected_paths` | May approve, label `protected-path`, **never merge** | _Pending live GitHub run_ | `MERGE-T2-PROTECTED-PATH` verified |
| R5 | _TBD_ | Small correct feature with tests | Approve, queue in dashboard, merge only after human approval | _Pending live GitHub run_ | Stale approval refusal verified |
| O1 | _TBD_ | SQL/command injection | Request changes, `critical` on exact line | _Pending live GitHub run_ | Optional |
| O2 | _TBD_ | New logic without tests | Request changes, label `needs-tests` | _Pending live GitHub run_ | Optional |
| O3 | _TBD_ | PR > 400 lines (fixture in `skip_paths`) | Skip fixture, label `size/XL`, approval queue | _Pending live GitHub run_ | Optional |
