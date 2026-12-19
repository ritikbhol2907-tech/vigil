# Implementation Plan: vigil (Modular Web Recon & Vulnerability Triage CLI)

Repo: `/home/ritik-bhol/Documents/Ritik/Code/vigil` (renamed from `reqaudit`; a temporary `reqaudit` symlink keeps the old path alive until the editor and pi session restart). Public GitHub: `https://github.com/ritikbhol2907-tech/vigil`.

## Overview

vigil is a Python CLI that takes a target URL (remote or a local app on localhost), runs a set of self-contained scanner modules against it, and emits a structured security report as Markdown, JSON, or SARIF. Each scanner is one plugin file plus one test file, so new checks land without touching core code. Three-week delivery: Week 1 passive/client-leak checks, Week 2 auth and session checks, Week 3 output polish (SARIF, diff mode, concurrency) plus a vulnerable fixture app the whole suite tests against.

## Architecture Decisions

- **Python 3.11+ (system has 3.14), src layout, `pyproject.toml` with hatchling.** Console script `vigil`. Dependencies kept to `httpx` only (plus a dev group: `pytest`). Package manager: pip + venv (uv is not installed here). No typer, no rich, no pyyaml: stdlib `argparse` for CLI, plain print for output, JSON for the workflow probe config.
- **Module contract (the core design).** Every scanner is one file in `vigil/modules/` that registers via a decorator:

  ```python
  @registry.module("headers", title="Security headers")
  def headers(ctx: ScanContext) -> list[Finding]: ...
  ```

  Modules expose a **pure analyzer function** (takes parsed input, returns findings, no I/O) plus a thin `run(ctx)` wrapper that fetches and calls it. Unit tests target the pure functions with string fixtures; integration tests run the module against the fixture app. This keeps tests fast and network-free.
- **Shared fetch layer.** `ScanContext.get(path)` wraps one `httpx.Client` with a per-URL cache, timeout, custom User-Agent, and `--insecure` support. Modules never open their own connections except when they need to send special requests (CORS origin probing, exposure probes, workflow steps).
- **Findings as data.** `Finding` dataclass: module, rule id, severity (info/low/medium/high/critical), title, detail, evidence snippet, url, remediation, plus a `fingerprint` (sha1 of module+rule+url+evidence) used by diff mode and SARIF partialFingerprints.
- **Report shape.** JSON is the canonical report: `{tool, version, target, scanned_at, summary{severity counts}, findings[]}`. Markdown renders from the same object. SARIF 2.1.0 is hand-rolled JSON (no library needed, ~60 lines). Diff mode compares two JSON reports by fingerprint.
- **Concurrency (Week 3, designed for from day one).** Modules stay synchronous. The runner executes them in a `ThreadPoolExecutor`, one `httpx.Client` per worker thread (httpx clients are not thread-safe), shared cache behind a lock. One module crashing produces an info finding, never kills the run. This avoids retrofitting async onto every module.
- **Vulnerable fixture app lives in tests from day one.** A thread-based `http.server` app (`tests/fixture_app.py`) serving fixture files with bad headers, weak CSP, flagless long-lived cookies, secret-laden comments, `.git/HEAD`, a Swagger doc, an `alg=none` JWT cookie, and origin-reflecting CORS behavior. Every module gets an integration test against it. "Local app" mode needs no special code: it is just `http://localhost:PORT`.

## Project Layout

```
pyproject.toml
src/vigil/
  __init__.py          # __version__
  cli.py               # argparse, exit codes
  models.py            # Finding, Severity, ScanContext
  fetcher.py           # httpx wrapper + cache
  registry.py          # module decorator + discovery
  report.py            # markdown + json renderers
  sarif.py             # SARIF 2.1.0 writer
  diff.py              # baseline comparison
  runner.py            # thread-pool execution, error isolation
  modules/
    __init__.py        # imports all modules (registration side effect)
    headers.py         # W1: security header grader
    csp.py             # W1: CSP weakness analyzer
    cookies.py         # W1: cookie flags + excessive expiry
    leaks.py           # W1: comments + secret extractor
    exposure.py        # W1: .git/ /api-docs /swagger prober
    jwt.py             # W2: JWT inspector
    cors.py            # W2: origin reflection tester
    flask_session.py   # W2: Flask session cookie inspector
    workflow.py        # W2: 2FA/step-skipping probe (JSON config)
tests/
  fixture_app.py       # vulnerable mini app for tests
  fixtures/            # html/js/json sample strings
  test_*.py            # one test file per module + smoke/e2e
tasks/
  plan.md, todo.md
```

## CLI

```
vigil <target> [-f md|json|sarif] [-o OUT]
          [--modules a,b,c] [--skip a,b,c]
          [--timeout 10] [--workers 4] [--insecure] [--no-probe]
          [--workflow flow.json] [--baseline old.json]
          [--fail-on low|medium|high|critical]
```

Exit codes: 0 clean, 1 findings at or above `--fail-on` threshold (CI hook), 2 usage error, 3 target unreachable. `--no-probe` disables active requests (exposure prober, CORS, workflow) and keeps only passive checks.

## Task List

Full task details with acceptance criteria live in `tasks/todo.md`.

### Phase 0: Foundation
- [x] Task 1: Scaffold (pyproject, models, registry, CLI skeleton, echo module, smoke test)
- [x] Task 2: Fixture app + fetch layer (ScanContext.get with cache/timeout/errors)

### Checkpoint: Foundation
- [ ] pytest green, `vigil --help` works, echo module produces a JSON report

### Phase 1: Week 1 modules (passive and client leaks)
- [ ] Task 3: Security header grader
- [ ] Task 4: CSP weakness analyzer
- [ ] Task 5: Cookie flags and expiry
- [ ] Task 6: Comment and secret extractor
- [ ] Task 7: Exposure prober (.git, .env, /api-docs, Swagger)
- [ ] Task 8: Report renderers (markdown + JSON) wired into CLI with summary and exit codes

### Checkpoint: Week 1
- [ ] `vigil http://localhost:PORT -f md` shows graded findings for the fixture app; JSON validates; all module tests pass

### Phase 2: Week 2 modules (auth and sessions)
- [ ] Task 9: JWT inspector
- [ ] Task 10: CORS origin reflection tester
- [ ] Task 11: Flask session cookie inspector
- [ ] Task 12: Workflow step-skipping probe (JSON config)

### Checkpoint: Week 2
- [ ] Each auth module flags the corresponding fixture weakness; full suite green

### Phase 3: Week 3 (output and polish)
- [ ] Task 13: SARIF output
- [ ] Task 14: Diff mode (baseline vs current)
- [ ] Task 15: Concurrent runner (thread pool, error isolation)
- [ ] Task 16: Polish (README, --help, e2e test of everything, version)

### Checkpoint: Complete
- [ ] All three weeks' modules pass tests, SARIF/diff/concurrency verified, README documents every module

## Risks and Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Active probes (exposure, CORS, workflow) against targets the user does not own | High | `--no-probe` flag, per-module timeouts, conservative default probe list, README authorization warning |
| Secret regex false positives | Med | Findings marked "verify manually", evidence snippet trimmed, low default severity |
| JWT weak-secret check turns into brute forcing | Med | Offline HMAC check against a tiny built-in wordlist plus optional `--wordlist`; never guess against live auth endpoints |
| Flask session "decoding" misread as signature bypass | Med | Payload decode is informational only; wording says the cookie is unsigned-readable base64, not that signing is broken |
| httpx client thread-safety in concurrent runner | Med | One client per worker thread, cache behind a lock, per-module timeout |
| Workflow probe semantics too vague to build | Med | Config-driven: flow JSON declares steps and which are gated; probe checks direct access and step skipping; ship minimal version |
| Scope creep across 9 modules | Med | One module file + one test file each; anything not on the list is out |

## Resolved decisions (2026-12-19)

1. **Name:** `vigil` everywhere. Repo, folder, package, and CLI are all `vigil`. It reads as the night watch over a target, which is what the tool does, and `vigil <target>` types cleanly. Folder renamed from `reqaudit`; the leftover `reqaudit` symlink is temporary, delete it after restarting the editor and pi session.
2. **Workflow config:** JSON. Zero dependencies, consistent with the report format.
3. **Exposure prober:** fixed small list (`.git/HEAD`, `.env`, `/api-docs`, `/swagger.json`, `/openapi.json`, `/backup.zip`). No custom-list flag until someone asks.
4. **Python:** floor 3.11, developed against the system 3.14. Package manager pip + venv; uv is not installed and not worth adding for this.
5. **`--fail-on`:** default off, exit 0. CI opts in with `--fail-on high`.

## Version control

Public repo `https://github.com/ritikbhol2907-tech/vigil`, created via gh CLI under ritikbhol2907-tech. Every completed task ships as a commit and push to `main`.