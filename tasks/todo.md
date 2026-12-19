# vigil Task List

Format per task: description, acceptance criteria, verification, dependencies, files, scope.
See `tasks/plan.md` for architecture decisions and open questions.

## Phase 0: Foundation

### Task 1: Scaffold, models, registry, CLI skeleton
**Description:** Create `pyproject.toml` (hatchling, dep: httpx, dev: pytest), src layout `src/vigil/`, core `models.py` (Severity enum, Finding dataclass with fingerprint), `registry.py` (module decorator + ordered discovery), `cli.py` (argparse: target, `-f`, `-o`, `--modules`, `--skip`, `--timeout`, `--version`; exit codes 0/2/3), and one `echo` module that returns a hardcoded finding. JSON report rendering inline for now.
**Acceptance criteria:**
- [x] `pip install -e .` works, `vigil --help` and `vigil --version` run
- [x] `vigil http://example.invalid -f json` emits valid JSON with the echo finding (no fetch needed yet)
- [x] `tests/test_smoke.py` covers registry discovery and fingerprint stability
**Verification:** `pytest` green; CLI runs from a clean venv.
**Dependencies:** None.
**Files:** `pyproject.toml`, `src/vigil/{__init__,models,registry,cli}.py`, `src/vigil/modules/{__init__,echo}.py`, `tests/test_smoke.py`
**Scope:** M

### Task 2: Vulnerable fixture app + fetch layer
**Description:** Build `tests/fixture_app.py`: a threaded `http.server` app serving `tests/fixtures/` with deliberately weak behavior (no security headers, weak CSP, flagless 30-year cookies, comments containing fake secrets, `/.git/HEAD` and `/swagger.json` routes, an `alg=none` JWT cookie, CORS that reflects any Origin). Then implement `fetcher.py`/`ScanContext.get()`: one `httpx.Client`, per-URL cache, timeout, custom UA, `--insecure`, network errors captured as structured results (not exceptions).
**Acceptance criteria:**
- [x] Fixture app starts on an ephemeral port in a pytest session fixture and stops after
- [x] Fetcher caches repeated URLs (second get makes no network call), honors timeout, returns error objects for dead hosts
- [x] `tests/test_fetcher.py` passes against the fixture app only (no internet)
**Verification:** `pytest tests/test_fetcher.py`
**Dependencies:** Task 1.
**Files:** `tests/fixture_app.py`, `tests/fixtures/*`, `src/vigil/fetcher.py`, `src/vigil/models.py` (ScanContext), `tests/test_fetcher.py`
**Scope:** M

## Phase 1: Week 1 modules

### Task 3: Security header grader (`headers.py`)
**Description:** Pure `grade(headers) -> list[Finding]` plus `run(ctx)`. Checks CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP. Produces per-header findings plus an overall A–F grade finding.
**Acceptance criteria:**
- [ ] Missing and weak values each produce findings with correct severity
- [ ] Grade finding reflects the mix (all-missing = F, all-strong = A)
- [ ] Unit test with header dicts; integration test flags the fixture app
**Verification:** `pytest tests/test_headers.py`
**Dependencies:** Task 2.
**Files:** `src/vigil/modules/headers.py`, `tests/test_headers.py`
**Scope:** S

### Task 4: CSP weakness analyzer (`csp.py`)
**Description:** Pure `analyze_csp(csp_string) -> list[Finding]`. Flags `unsafe-inline`, `unsafe-eval`, wildcard (`*`) and `https:`-wide origins in any directive, missing `default-src`/`base-uri`/`frame-ancestors`, data: in script-src. Runs on the CSP from the headers module's response.
**Acceptance criteria:**
- [ ] Each weakness class produces a distinct rule id
- [ ] Strong CSP produces zero findings
- [ ] Integration: fixture app CSP (contains unsafe-inline + wildcard) is flagged
**Verification:** `pytest tests/test_csp.py`
**Dependencies:** Task 2.
**Files:** `src/vigil/modules/csp.py`, `tests/test_csp.py`
**Scope:** S

### Task 5: Cookie flags and expiry (`cookies.py`)
**Description:** Pure `analyze_cookies(set_cookie_headers) -> list[Finding]`. Flags missing HttpOnly, missing Secure, missing/None SameSite, and excessive lifetime (Expires or Max-Age beyond 365 days; fixture uses 30 years). Cookie values are masked in evidence.
**Acceptance criteria:**
- [ ] One finding per cookie per violated flag, evidence shows name + masked value only
- [ ] 30-year expiry cookie flagged; 1-day cookie not flagged
- [ ] Integration: fixture cookies produce the expected finding set
**Verification:** `pytest tests/test_cookies.py`
**Dependencies:** Task 2.
**Files:** `src/vigil/modules/cookies.py`, `tests/test_cookies.py`
**Scope:** S

### Task 6: Comment and secret extractor (`leaks.py`)
**Description:** Pure `analyze_html/html_comments/js_css_comments(body) -> list[Finding]` extracting HTML, JS (`//`, `/* */`), and CSS comments, plus a secret regex pass (AWS AKIA, GitHub tokens, Google API keys, Slack tokens, private key blocks, inline JWTs, `api_key=`/`password=` assignments). Findings include a trimmed evidence snippet and a "verify manually" note. Secrets inside comments are reported once with both sources noted.
**Acceptance criteria:**
- [ ] Fixture page's planted fake secrets are all found; clean page yields none
- [ ] Evidence snippets trimmed to ~80 chars, cookie/session values masked where they are real-looking
- [ ] Unit tests per pattern class + integration test
**Verification:** `pytest tests/test_leaks.py`
**Dependencies:** Task 2.
**Files:** `src/vigil/modules/leaks.py`, `tests/test_leaks.py`, `tests/fixtures/leaky.html`
**Scope:** M

### Task 7: Exposure prober (`exposure.py`)
**Description:** `run(ctx)` probes a small default path list (`.git/HEAD`, `.env`, `/api-docs`, `/swagger.json`, `/openapi.json`, `/backup.zip`) with GET (size-capped, redirect-follow off), flagging 200s and interesting bodies (e.g. `.git/HEAD` starting with `ref:`, JSON with `openapi`/`swagger` keys). Skipped entirely under `--no-probe`. Per-path timeout, parallelism inherited from the Week 3 runner.
**Acceptance criteria:**
- [ ] Fixture app's exposed `.git/HEAD` and `/swagger.json` are flagged; 404 paths are not
- [ ] `--no-probe` runs zero probe requests
- [ ] Body content sniffing distinguishes real exposures from soft-404 pages
**Verification:** `pytest tests/test_exposure.py`
**Dependencies:** Task 2.
**Files:** `src/vigil/modules/exposure.py`, `tests/test_exposure.py`
**Scope:** S

### Task 8: Report renderers and CLI wiring
**Description:** Move JSON rendering into `report.py`, add Markdown renderer (summary table, findings grouped by module with severity, evidence in code blocks). Wire CLI: run all registered modules (sequential for now), render selected format, write `-o` or stdout, apply `--fail-on` exit code. Remove the echo module.
**Acceptance criteria:**
- [ ] `vigil http://localhost:PORT -f md` renders all Week 1 findings for the fixture app
- [ ] `-f json` schema matches plan.md (tool, version, target, scanned_at, summary, findings)
- [ ] `--fail-on high` exits 1 when a high finding exists, 0 otherwise
**Verification:** `pytest tests/test_report.py` + manual run against fixture app
**Dependencies:** Tasks 3–7.
**Files:** `src/vigil/report.py`, `src/vigil/cli.py`, `src/vigil/runner.py` (sequential stub), delete `modules/echo.py`, `tests/test_report.py`
**Scope:** M

### Checkpoint: Week 1
- [ ] Full suite green, e2e run against fixture app produces a readable Markdown report with all Week 1 modules active

## Phase 2: Week 2 modules

### Task 9: JWT inspector (`jwt.py`)
**Description:** Find JWTs in cookies, headers, and response bodies (regex on `eyJ...` triplets). Pure `inspect_jwt(token) -> list[Finding]`: `alg=none`/`alg: null`, asymmetric-to-symmetric confusion note (RS256 token + secret check), weak secret via offline HMAC check against a tiny built-in wordlist (`secret`, `password`, `123456`, `jwt_secret`, ...) plus optional `--wordlist` file, missing `exp`/`nbf`, `kid` containing injection characters (`'`, `"`, `..`, `/`) with template strings reported, sensitive claims (password, ssn, role=admin) flagged informational. Never contacts any auth endpoint.
**Acceptance criteria:**
- [ ] Fixture app's `alg=none` cookie and a weak-secret HS256 token are flagged; a strong random-secret token is not
- [ ] kid injection templates detected without executing anything
- [ ] Malformed tokens produce one info finding, not a crash
**Verification:** `pytest tests/test_jwt.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/modules/jwt.py`, `tests/test_jwt.py`, fixture app JWT routes
**Scope:** M

### Task 10: CORS origin reflection tester (`cors.py`)
**Description:** For origins `[https://evil.example, null, https://evil.example.attacker.tld]` (and a subdomain-style variant of the target host), send a GET with each `Origin` and check `Access-Control-Allow-Origin` reflection plus `Access-Control-Allow-Credentials: true`. Findings only when reflected AND credentialed (or reflected on `null`), severity reflects credentials. Skipped under `--no-probe`.
**Acceptance criteria:**
- [ ] Fixture app (reflects any origin, allows credentials) is flagged high
- [ ] A server that returns a fixed whitelist origin is not flagged
- [ ] No flag when reflection happens without credentials (informational at most)
**Verification:** `pytest tests/test_cors.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/modules/cors.py`, `tests/test_cors.py`, fixture app CORS route
**Scope:** S

### Task 11: Flask session cookie inspector (`flask_session.py`)
**Description:** Detect `session=` cookies with itsdangerous-style structure (`payload.timestamp.signature`). Report: missing Secure/HttpOnly/SameSite (delegating flag findings to cookies module rules but scoped to session cookies), payload base64-decoded and shown informationally (flagged medium if it contains password/token/role-like keys), and a note that decode proves readability, not signature validity. Pure `analyze_flask_session(cookie_value) -> list[Finding]`.
**Acceptance criteria:**
- [ ] Fixture Flask-style session cookie with sensitive-looking payload and no flags is flagged
- [ ] Non-Flask `session`-named cookies (different structure) are not misreported
- [ ] Wording never claims signature bypass
**Verification:** `pytest tests/test_flask_session.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/modules/flask_session.py`, `tests/test_flask_session.py`
**Scope:** S

### Task 12: Workflow step-skipping probe (`workflow.py`)
**Description:** `--workflow flow.json` where flow is `{"steps": [{"name": "login", "url": "/login", "method": "POST", "data": {...}}, {"name": "2fa", "url": "/2fa", "gated": true}, {"name": "dashboard", "url": "/dashboard", "gated": true}]}`. Probe: (a) request each gated step URL with no cookies at all, (b) request gated step N with only cookies from steps before the first gated step. Flag any 2xx where the flow marks the step gated (expected: redirect/401/403). Login-style steps submit form data and keep the cookie jar. Skipped under `--no-probe` or when no `--workflow` given.
**Acceptance criteria:**
- [ ] Fixture app with a gated `/dashboard` that answers 200 without login is flagged
- [ ] A properly gated fixture route (302 to login) is not flagged
- [ ] Missing/invalid flow file exits 2 with a clear message
**Verification:** `pytest tests/test_workflow.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/modules/workflow.py`, `tests/test_workflow.py`, fixture app gated routes, `tests/fixtures/flow.json`
**Scope:** M

### Checkpoint: Week 2
- [ ] All four auth modules pass unit + integration tests; full suite green

## Phase 3: Week 3 output and polish

### Task 13: SARIF output (`sarif.py`)
**Description:** `-f sarif` emits SARIF 2.1.0: one rule per (module, rule) pair seen in findings (id, shortDescription, defaultConfiguration level mapped from severity), results with ruleId, message, partialFingerprints from Finding.fingerprint, and physicalLocation pointing at the target URL.
**Acceptance criteria:**
- [ ] Output parses as JSON and contains `$schema`, `runs[0].tool.driver.rules`, `results`
- [ ] Rule ids match finding rule ids; severities map to SARIF levels (error/warning/note)
- [ ] Test asserts structure on a fixed findings list (no network)
**Verification:** `pytest tests/test_sarif.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/sarif.py`, `tests/test_sarif.py`, `src/vigil/cli.py`
**Scope:** S

### Task 14: Diff mode (`diff.py`)
**Description:** `--baseline report.json` compares baseline vs current by fingerprint. Output: added, removed, and severity-changed findings (markdown table or JSON patch depending on `-f`). `--fail-on-regression` exits 1 when any finding was added at or above the `--fail-on` severity.
**Acceptance criteria:**
- [ ] Identical reports diff to zero changes
- [ ] Removed/added/severity-change cases each produce correct sections in a unit test with two hand-built reports
- [ ] Regression exit code works end to end
**Verification:** `pytest tests/test_diff.py`
**Dependencies:** Task 8.
**Files:** `src/vigil/diff.py`, `tests/test_diff.py`, `src/vigil/cli.py`
**Scope:** S

### Task 15: Concurrent runner (`runner.py`)
**Description:** Replace the sequential stub with `ThreadPoolExecutor(max_workers=--workers, default 4)`. Each worker gets its own `httpx.Client` (thread-local); shared response cache behind a `threading.Lock`. Per-module timeout via `--timeout`. A module raising an exception is caught and turned into an info-severity finding "module X crashed: <error>" so one bad module never kills the report. Module order in output stays deterministic (registration order) regardless of completion order.
**Acceptance criteria:**
- [ ] All modules run concurrently: wall time for the fixture app scan is meaningfully below the sum of per-module times (assert with a sleep-instrumented test module)
- [ ] A deliberately crashing module produces an info finding and the rest still report
- [ ] Output ordering is stable across runs
**Verification:** `pytest tests/test_runner.py`
**Dependencies:** Task 8 (tasks 9–12 may still be landing; runner must not block them).
**Files:** `src/vigil/runner.py`, `src/vigil/fetcher.py`, `tests/test_runner.py`
**Scope:** M

### Task 16: Polish and docs
**Description:** README with install, usage, module list (what each check does), SARIF/GitHub Code Scanning example, diff-mode example, and an authorization warning. `--help` text pass. End-to-end test running every module against the fixture app and asserting the full expected finding set. Version set to 0.3.0.
**Acceptance criteria:**
- [ ] `vigil http://localhost:PORT` (fixture) reports every planted weakness across all modules in one run
- [ ] README examples copy-paste correctly
- [ ] Full suite green in a fresh venv
**Verification:** `pytest` (whole suite) + manual CLI run
**Dependencies:** Tasks 13–15.
**Files:** `README.md`, `src/vigil/cli.py`, `tests/test_e2e.py`
**Scope:** M

## Parallelization Notes

- Tasks 3–7 are independent of each other once Task 2 lands (safe to parallelize).
- Tasks 9–12 are independent once Task 8 lands.
- Task 15 must not start before the module API is frozen (after Task 8) but can overlap 9–12.
- Everything else is sequential.