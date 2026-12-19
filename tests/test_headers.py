"""Task 3 tests: pure header grading plus integration against the fixture app."""

from __future__ import annotations

from vigil.fetcher import Fetcher
from vigil.models import ScanContext, Severity
from vigil.modules.headers import grade, run

STRONG_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; base-uri 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

ALL_MISSING_RULES = {
    "missing-csp", "missing-hsts", "missing-xfo", "missing-xcto",
    "missing-referrer-policy", "missing-permissions-policy",
    "missing-coop", "missing-corp", "grade",
}


def _rules(findings) -> set[str]:
    return {finding.rule for finding in findings}


def _grade(findings):
    return next(finding for finding in findings if finding.rule == "grade")


def test_all_missing_is_grade_f():
    findings = grade({})
    assert _rules(findings) == ALL_MISSING_RULES
    assert _grade(findings).title.endswith(": F")
    assert _grade(findings).severity is Severity.INFO


def test_all_strong_is_grade_a():
    findings = grade(STRONG_HEADERS)
    assert _rules(findings) == {"grade"}
    assert findings[0].title.endswith(": A")


def test_header_lookup_is_case_insensitive():
    odd_case = {key.title(): value for key, value in STRONG_HEADERS.items()}
    assert _rules(grade(odd_case)) == {"grade"}


def test_weak_values_flagged_with_correct_severity():
    findings = grade({
        "Content-Security-Policy": "default-src * 'unsafe-inline'",
        "Strict-Transport-Security": "max-age=600",
        "X-Frame-Options": "ALLOW-FROM https://old.example",
        "X-Content-Type-Options": "sniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    })
    by_rule = {finding.rule: finding for finding in findings}
    assert set(by_rule) == {"weak-csp", "weak-hsts", "weak-xfo", "weak-xcto", "grade"}
    assert by_rule["weak-csp"].severity is Severity.HIGH
    assert by_rule["weak-hsts"].severity is Severity.LOW
    assert by_rule["weak-xfo"].severity is Severity.MEDIUM
    assert by_rule["weak-xcto"].severity is Severity.LOW
    assert by_rule["grade"].title.endswith(": C")  # 4 of 8 checks passed


def test_frame_ancestors_counts_as_xfo_protection():
    headers = {key: value for key, value in STRONG_HEADERS.items()
               if key != "X-Frame-Options"}
    assert "missing-xfo" not in _rules(grade(headers))


def test_frame_ancestors_wildcard_is_weak():
    findings = grade({"Content-Security-Policy": "default-src 'self'; frame-ancestors *"})
    assert "weak-xfo" in _rules(findings)


def test_hsts_without_max_age_is_weak():
    findings = grade({"Strict-Transport-Security": "includeSubDomains"})
    assert "weak-hsts" in _rules(findings)


def test_run_flags_fixture_app(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        ctx = ScanContext(target=fixture_app.url, fetcher=fetcher)
        findings = run(ctx)
    rules = _rules(findings)
    # The fixture app sends only a weak CSP and nothing else.
    assert {"weak-csp", "missing-hsts", "missing-xfo", "missing-xcto",
            "missing-referrer-policy", "missing-permissions-policy",
            "missing-coop", "missing-corp"} <= rules
    assert _grade(findings).title.endswith(": F")
    assert all(finding.url == fixture_app.url for finding in findings)


def test_run_unreachable_target_reports_info_finding():
    with Fetcher(timeout=2) as fetcher:
        ctx = ScanContext(target="http://127.0.0.1:9/", fetcher=fetcher)
        findings = run(ctx)
    assert [finding.rule for finding in findings] == ["fetch-failed"]
    assert findings[0].severity is Severity.INFO