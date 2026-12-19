"""CSP weakness analyzer: per-directive review of a Content-Security-Policy.

The headers module (Task 3) flags a wholly missing or coarse-weak CSP; this
module digs into directive-level weaknesses. Severity scheme:
  HIGH   - enables script injection or allows loading from anywhere
  MEDIUM - weakens the policy or omits a recommended directive
  LOW    - hygiene
"""

from __future__ import annotations

from ..models import Finding, ScanContext, Severity
from ..registry import module

MODULE = "csp"


def _finding(rule: str, severity: Severity, title: str, *, detail: str = "",
             evidence: str = "", url: str | None = None, remediation: str = "") -> Finding:
    return Finding(module=MODULE, rule=rule, severity=severity, title=title,
                   detail=detail, evidence=evidence, url=url, remediation=remediation)


def _parse(csp: str) -> dict[str, list[str]]:
    """Directive name (lowercased) -> source tokens. Repeated directives merge."""
    directives: dict[str, list[str]] = {}
    for chunk in csp.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        directives.setdefault(tokens[0].lower(), []).extend(s.lower() for s in tokens[1:])
    return directives


def analyze_csp(csp: str, url: str | None = None) -> list[Finding]:
    """Pure analyzer: one CSP string in, findings out. One finding per weakness class."""
    directives = _parse(csp)
    findings: list[Finding] = []

    def flag(rule: str, severity: Severity, title: str, *,
             detail: str = "", evidence: str = "", remediation: str = "") -> None:
        findings.append(Finding(module=MODULE, rule=rule, severity=severity, title=title,
                                detail=detail, evidence=evidence, url=url, remediation=remediation))

    def affected(token: str) -> list[str]:
        return [name for name, sources in directives.items() if token in sources]

    if dirs := affected("'unsafe-inline'"):
        flag("unsafe-inline", Severity.HIGH, "CSP allows 'unsafe-inline'",
             detail="Inline scripts/styles are permitted, which defeats CSP's XSS protection.",
             evidence=", ".join(dirs),
             remediation="Remove 'unsafe-inline'; use nonces or hashes for required inline code.")
    if dirs := affected("'unsafe-eval'"):
        flag("unsafe-eval", Severity.MEDIUM, "CSP allows 'unsafe-eval'",
             detail="eval() and Function-constructor style code is permitted.",
             evidence=", ".join(dirs),
             remediation="Remove 'unsafe-eval' from the policy.")
    if dirs := affected("*"):
        flag("wildcard-source", Severity.HIGH, "CSP uses wildcard source '*'",
             detail="Resources may load from any origin.",
             evidence=", ".join(dirs),
             remediation="Replace '*' with an explicit allowlist of origins.")
    if dirs := [name for name, sources in directives.items()
                if "https:" in sources or "http:" in sources]:
        flag("wide-origin", Severity.MEDIUM, "CSP allows a scheme-wide origin",
             detail="A bare 'https:' or 'http:' source permits any origin using that scheme.",
             evidence=", ".join(dirs),
             remediation="Replace scheme-wide sources with explicit origins.")
    for name, title, remediation in (
        ("default-src", "CSP is missing default-src",
         "Add default-src as the fallback policy for all resource types."),
        ("base-uri", "CSP is missing base-uri",
         "Add base-uri 'self' (or 'none') to block <base> injection."),
        ("frame-ancestors", "CSP is missing frame-ancestors",
         "Add frame-ancestors 'none' or 'self' to control framing."),
    ):
        if name not in directives:
            flag(f"missing-{name}",
                 Severity.LOW if name == "base-uri" else Severity.MEDIUM,
                 title, remediation=remediation)
    if "data:" in directives.get("script-src", []):
        flag("data-in-script-src", Severity.HIGH, "CSP script-src allows data: URIs",
             detail="data: URIs can carry attacker-controlled script content.",
             remediation="Remove data: from script-src.")
    return findings


@module("csp", title="CSP weakness analyzer")
def run(ctx: ScanContext) -> list[Finding]:
    result = ctx.get(ctx.target)
    if not result.ok:
        return []  # the headers module already reports unreachable targets
    csp = result.headers.get("content-security-policy")
    if not csp:
        return []  # a wholly missing CSP is the headers module's finding
    return analyze_csp(csp, url=result.url)