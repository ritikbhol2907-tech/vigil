"""Security header grader: presence and basic strength of hardening headers.

Coarse by design: the CSP check here only flags obvious weaknesses; the
detailed per-directive analysis lives in modules/csp.py (Task 4).
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..models import Finding, ScanContext, Severity
from ..registry import module

MODULE = "headers"
_HSTS_MIN_MAX_AGE = 31536000  # 1 year, the practical floor for HSTS


def _finding(rule: str, severity: Severity, title: str, *, detail: str = "",
             evidence: str = "", url: str | None = None, remediation: str = "") -> Finding:
    return Finding(module=MODULE, rule=rule, severity=severity, title=title,
                   detail=detail, evidence=evidence, url=url, remediation=remediation)


def _csp_weakness(csp: str) -> str | None:
    lowered = csp.lower()
    if "'unsafe-inline'" in lowered:
        return "allows 'unsafe-inline'"
    if "'unsafe-eval'" in lowered:
        return "allows 'unsafe-eval'"
    for directive in lowered.split(";"):
        tokens = directive.split()
        if len(tokens) > 1 and "*" in tokens[1:]:
            return "uses wildcard source '*'"
    return None


def _frame_ancestors(csp: str) -> str | None:
    for directive in csp.split(";"):
        name, _, rest = directive.strip().partition(" ")
        if name.lower() == "frame-ancestors":
            return rest.strip()
    return None


def _hsts_weakness(hsts: str) -> str | None:
    match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
    if match is None:
        return "no max-age directive"
    if int(match.group(1)) < _HSTS_MIN_MAX_AGE:
        return f"max-age={match.group(1)} is under 1 year"
    return None


def _xfo_weakness(value: str) -> str | None:
    if value.upper() not in ("DENY", "SAMEORIGIN"):
        return f"unexpected value {value!r}"
    return None


def grade(headers: Mapping[str, str], url: str | None = None) -> list[Finding]:
    """Pure analyzer: response headers in, findings out. Keys match case-insensitively.

    Each of the 8 checks emits at most one finding (missing or weak); the
    grade finding summarizes the pass ratio.
    """
    headers = {key.lower().strip(): value.strip() for key, value in headers.items()}
    checks: list[tuple[str, list[Finding]]] = []

    def add(name: str, finding: Finding | None) -> None:
        checks.append((name, [finding] if finding else []))

    csp = headers.get("content-security-policy")
    if csp is None:
        add("csp", _finding("missing-csp", Severity.HIGH,
                            "Content-Security-Policy header missing", url=url,
                            remediation="Set a restrictive CSP covering script-src, base-uri and frame-ancestors."))
    elif weakness := _csp_weakness(csp):
        add("csp", _finding("weak-csp", Severity.HIGH,
                            "Content-Security-Policy is weak",
                            detail=f"CSP {weakness}.", evidence=csp[:80], url=url,
                            remediation="Remove 'unsafe-inline', 'unsafe-eval' and wildcard sources."))
    else:
        add("csp", None)

    hsts = headers.get("strict-transport-security")
    if hsts is None:
        add("hsts", _finding("missing-hsts", Severity.LOW,
                             "Strict-Transport-Security header missing", url=url,
                             remediation="Send HSTS with max-age>=31536000 and includeSubDomains over HTTPS."))
    elif weakness := _hsts_weakness(hsts):
        add("hsts", _finding("weak-hsts", Severity.LOW,
                             "Strict-Transport-Security is weak",
                             detail=f"HSTS {weakness}.", evidence=hsts[:80], url=url,
                             remediation="Raise max-age to at least 31536000."))
    else:
        add("hsts", None)

    xfo = headers.get("x-frame-options")
    frame_ancestors = _frame_ancestors(csp) if csp else None
    if xfo is not None:
        weakness = _xfo_weakness(xfo)
        add("xfo", None if weakness is None else _finding(
            "weak-xfo", Severity.MEDIUM, "X-Frame-Options value is weak",
            detail=f"X-Frame-Options {weakness}.", evidence=xfo[:80], url=url,
            remediation="Use DENY or SAMEORIGIN, or CSP frame-ancestors 'none'/'self'."))
    elif frame_ancestors is None:
        add("xfo", _finding("missing-xfo", Severity.MEDIUM,
                            "No clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                            url=url, remediation="Send X-Frame-Options: DENY or a CSP frame-ancestors directive."))
    elif "*" in frame_ancestors.split() or "unsafe" in frame_ancestors.lower():
        add("xfo", _finding("weak-xfo", Severity.MEDIUM,
                            "CSP frame-ancestors is too permissive",
                            evidence=frame_ancestors[:80], url=url,
                            remediation="Restrict frame-ancestors to 'none' or trusted origins."))
    else:
        add("xfo", None)

    xcto = headers.get("x-content-type-options")
    if xcto is None:
        add("xcto", _finding("missing-xcto", Severity.LOW,
                             "X-Content-Type-Options header missing", url=url,
                             remediation="Send X-Content-Type-Options: nosniff."))
    elif xcto.lower() != "nosniff":
        add("xcto", _finding("weak-xcto", Severity.LOW,
                             "X-Content-Type-Options value is weak",
                             detail=f"Expected 'nosniff', got {xcto!r}.", evidence=xcto[:80],
                             url=url, remediation="Send X-Content-Type-Options: nosniff."))
    else:
        add("xcto", None)

    for lookup, name, title, remediation in (
        ("referrer-policy", "referrer-policy", "Referrer-Policy header missing",
         "Send a Referrer-Policy such as 'strict-origin-when-cross-origin'."),
        ("permissions-policy", "permissions-policy", "Permissions-Policy header missing",
         "Send a Permissions-Policy disabling unneeded browser features."),
        ("cross-origin-opener-policy", "coop", "Cross-Origin-Opener-Policy header missing",
         "Send Cross-Origin-Opener-Policy: same-origin."),
        ("cross-origin-resource-policy", "corp", "Cross-Origin-Resource-Policy header missing",
         "Send Cross-Origin-Resource-Policy: same-origin or same-site."),
    ):
        add(name, None if headers.get(lookup) else _finding(
            f"missing-{name}", Severity.LOW, title, url=url, remediation=remediation))

    findings = [finding for _, group in checks for finding in group]
    passed = sum(1 for _, group in checks if not group)
    total = len(checks)
    ratio = passed / total
    letter = ("A" if ratio == 1 else
              "B" if ratio >= 0.75 else
              "C" if ratio >= 0.5 else
              "D" if ratio >= 0.25 else "F")
    findings.append(_finding("grade", Severity.INFO,
                             f"Overall security header grade: {letter}",
                             detail=f"{passed}/{total} header checks passed.",
                             evidence=", ".join(name for name, group in checks if group),
                             url=url))
    return findings


@module("headers", title="Security headers")
def run(ctx: ScanContext) -> list[Finding]:
    result = ctx.get(ctx.target)
    if not result.ok:
        return [_finding("fetch-failed", Severity.INFO,
                         "Target unreachable; headers not evaluated",
                         detail=result.error or "", url=result.url)]
    return grade(result.headers, url=result.url)