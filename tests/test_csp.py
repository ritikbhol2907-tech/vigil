"""Task 4 tests: pure CSP analysis plus integration against the fixture app."""

from __future__ import annotations

from fixture_app import WEAK_CSP

from vigil.fetcher import Fetcher
from vigil.models import ScanContext, Severity
from vigil.modules.csp import analyze_csp, run

STRONG_CSP = ("default-src 'self'; script-src 'self'; object-src 'none'; "
              "base-uri 'self'; frame-ancestors 'none'")


def _rules(findings) -> set[str]:
    return {finding.rule for finding in findings}


def _by_rule(findings) -> dict[str, object]:
    return {finding.rule: finding for finding in findings}


def test_strong_csp_produces_no_findings():
    assert analyze_csp(STRONG_CSP) == []


def test_unsafe_inline_flagged_high():
    findings = analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")
    assert _by_rule(findings)["unsafe-inline"].severity is Severity.HIGH


def test_unsafe_eval_flagged():
    findings = analyze_csp("default-src 'self'; script-src 'unsafe-eval'")
    assert _by_rule(findings)["unsafe-eval"].severity is Severity.MEDIUM


def test_wildcard_source_flagged_high():
    findings = analyze_csp("default-src *; script-src 'self'")
    assert _by_rule(findings)["wildcard-source"].severity is Severity.HIGH


def test_wide_origin_flagged():
    findings = analyze_csp("default-src 'self'; connect-src https:")
    by_rule = _by_rule(findings)
    assert by_rule["wide-origin"].severity is Severity.MEDIUM
    assert "connect-src" in by_rule["wide-origin"].evidence


def test_missing_directives_flagged():
    findings = analyze_csp("script-src 'self'")
    by_rule = _by_rule(findings)
    assert {"missing-default-src", "missing-base-uri", "missing-frame-ancestors"} <= set(by_rule)
    assert by_rule["missing-default-src"].severity is Severity.MEDIUM
    assert by_rule["missing-base-uri"].severity is Severity.LOW
    assert by_rule["missing-frame-ancestors"].severity is Severity.MEDIUM


def test_data_in_script_src_flagged_high():
    findings = analyze_csp("default-src 'self'; script-src 'self' data:")
    assert _by_rule(findings)["data-in-script-src"].severity is Severity.HIGH
    # data: outside script-src is not this rule's concern
    assert "data-in-script-src" not in _rules(analyze_csp("default-src 'self'; img-src data:"))


def test_one_finding_per_class_even_across_directives():
    findings = analyze_csp("default-src 'unsafe-inline'; script-src 'unsafe-inline'")
    inline = [f for f in findings if f.rule == "unsafe-inline"]
    assert len(inline) == 1
    assert inline[0].evidence == "default-src, script-src"


def test_fixture_csp_is_flagged():
    # WEAK_CSP = "default-src * 'unsafe-inline' 'unsafe-eval'"
    assert _rules(analyze_csp(WEAK_CSP)) == {
        "unsafe-inline", "unsafe-eval", "wildcard-source",
        "missing-base-uri", "missing-frame-ancestors",
    }


def test_run_flags_fixture_app(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        ctx = ScanContext(target=fixture_app.url, fetcher=fetcher)
        findings = run(ctx)
    assert {"unsafe-inline", "wildcard-source"} <= _rules(findings)


def test_run_silent_when_target_has_no_csp(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        ctx = ScanContext(target=fixture_app.url + "/api-docs", fetcher=fetcher)
        assert run(ctx) == []


def test_run_silent_when_target_unreachable():
    with Fetcher(timeout=2) as fetcher:
        ctx = ScanContext(target="http://127.0.0.1:9/", fetcher=fetcher)
        assert run(ctx) == []