"""Task 5 tests: pure cookie analysis plus integration against the fixture app."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fixture_app import INDEX_COOKIES

from vigil.fetcher import Fetcher
from vigil.models import ScanContext, Severity
from vigil.modules.cookies import analyze_cookies, run

STRONG_COOKIE = "id=abcdef; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax"


def _rules(findings) -> set[str]:
    return {finding.rule for finding in findings}


def _by_rule(findings) -> dict[str, list]:
    grouped: dict[str, list] = {}
    for finding in findings:
        grouped.setdefault(finding.rule, []).append(finding)
    return grouped


def test_strong_one_day_cookie_is_clean():
    assert analyze_cookies([STRONG_COOKIE]) == []


def test_bare_cookie_flags_everything_but_lifetime():
    findings = analyze_cookies(["theme=dark; Path=/"])
    by_rule = _by_rule(findings)
    assert set(by_rule) == {"missing-httponly", "missing-secure", "missing-samesite"}
    assert by_rule["missing-httponly"][0].severity is Severity.MEDIUM
    assert by_rule["missing-secure"][0].severity is Severity.MEDIUM
    assert by_rule["missing-samesite"][0].severity is Severity.LOW


def test_samesite_none_is_flagged():
    findings = analyze_cookies(["id=x; HttpOnly; Secure; SameSite=None"])
    assert _rules(findings) == {"missing-samesite"}


def test_thirty_year_cookie_is_flagged():
    findings = analyze_cookies(["session_id=abc123; Path=/; Max-Age=946080000"])
    assert "excessive-lifetime" in _rules(findings)


def test_excessive_expires_is_flagged_but_near_expiry_is_not():
    far = (datetime.now(timezone.utc) + timedelta(days=400)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    near = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    assert "excessive-lifetime" in _rules(analyze_cookies([f"id=x; Expires={far}"]))
    assert "excessive-lifetime" not in _rules(analyze_cookies([f"id=x; Expires={near}"]))


def test_evidence_and_details_never_leak_the_value():
    secret = "supersecretvalue123"
    findings = analyze_cookies([f"session={secret}; Path=/"])
    assert findings
    for finding in findings:
        assert secret not in finding.evidence
        assert secret not in finding.detail
        assert secret not in finding.title
    assert findings[0].evidence == "session=sup***"


def test_one_finding_per_cookie_per_flag():
    findings = analyze_cookies(["a=1; Path=/", "b=2; Path=/"])
    assert len(_by_rule(findings)["missing-httponly"]) == 2
    assert len(_by_rule(findings)["missing-secure"]) == 2


def test_garbage_headers_do_not_crash():
    findings = analyze_cookies(["novalue", "bad=1; Max-Age=notanumber; Expires=not-a-date"])
    assert "missing-httponly" in _rules(findings)
    assert "excessive-lifetime" not in _rules(findings)


def test_run_flags_fixture_cookies(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        ctx = ScanContext(target=fixture_app.url, fetcher=fetcher)
        findings = run(ctx)
    # Fixture: session_id (30-year, flagless) + theme (flagless) = 7 findings.
    by_rule = _by_rule(findings)
    assert len(by_rule["missing-httponly"]) == 2
    assert len(by_rule["missing-secure"]) == 2
    assert len(by_rule["missing-samesite"]) == 2
    assert len(by_rule["excessive-lifetime"]) == 1
    assert len(findings) == 7
    assert any(f.evidence == "session_id=abc***" for f in findings)
    assert not any("abc123" in f.evidence for f in findings)