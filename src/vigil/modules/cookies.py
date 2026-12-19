"""Cookie flags and expiry analyzer.

Flags missing HttpOnly/Secure/SameSite (including SameSite=None) and
lifetimes beyond 365 days. Cookie values never appear unmasked in any
finding field — evidence carries only name + masked value.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from ..models import Finding, ScanContext, Severity
from ..registry import module

MODULE = "cookies"
_MAX_LIFETIME_SECONDS = 365 * 24 * 3600


def _finding(rule: str, severity: Severity, title: str, *, detail: str = "",
             evidence: str = "", url: str | None = None, remediation: str = "") -> Finding:
    return Finding(module=MODULE, rule=rule, severity=severity, title=title,
                   detail=detail, evidence=evidence, url=url, remediation=remediation)


def _parse_set_cookie(header: str) -> tuple[str, str, dict[str, str]]:
    """Split a raw Set-Cookie header into (name, value, lowercased attributes)."""
    parts = header.split(";")
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return name.strip(), value, attrs


def _mask(value: str) -> str:
    return value[:3] + "***" if len(value) > 3 else "***"


def _lifetime_seconds(attrs: dict[str, str]) -> int | None:
    """Declared lifetime in seconds: Max-Age wins over Expires, per browser rules."""
    if "max-age" in attrs:
        try:
            return int(attrs["max-age"])
        except ValueError:
            pass  # RFC 6265: an invalid Max-Age is ignored; fall back to Expires
    if "expires" in attrs:
        try:
            expires = parsedate_to_datetime(attrs["expires"])
        except (TypeError, ValueError):
            return None
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return int((expires - datetime.now(timezone.utc)).total_seconds())
    return None


def analyze_cookies(set_cookie_headers: list[str], url: str | None = None) -> list[Finding]:
    """Pure analyzer: raw Set-Cookie headers in, findings out.

    At most one finding per cookie per violated flag.
    """
    findings: list[Finding] = []
    for header in set_cookie_headers:
        name, value, attrs = _parse_set_cookie(header)
        evidence = f"{name}={_mask(value)}"

        if "httponly" not in attrs:
            findings.append(_finding(
                "missing-httponly", Severity.MEDIUM,
                f"Cookie '{name}' is missing HttpOnly",
                detail="JavaScript can read this cookie via document.cookie.",
                evidence=evidence, url=url,
                remediation="Add the HttpOnly attribute."))
        if "secure" not in attrs:
            findings.append(_finding(
                "missing-secure", Severity.MEDIUM,
                f"Cookie '{name}' is missing Secure",
                detail="The cookie can be sent over plain HTTP.",
                evidence=evidence, url=url,
                remediation="Add the Secure attribute and serve the site over HTTPS."))
        samesite = attrs.get("samesite")
        if samesite is None:
            findings.append(_finding(
                "missing-samesite", Severity.LOW,
                f"Cookie '{name}' has no SameSite attribute",
                detail="No CSRF protection is declared for this cookie.",
                evidence=evidence, url=url,
                remediation="Set SameSite=Lax (or Strict)."))
        elif samesite.lower() == "none":
            findings.append(_finding(
                "missing-samesite", Severity.LOW,
                f"Cookie '{name}' sets SameSite=None",
                detail="The cookie is sent on all cross-site requests.",
                evidence=evidence, url=url,
                remediation="Use SameSite=Lax (or Strict) unless cross-site sending is required."))
        lifetime = _lifetime_seconds(attrs)
        if lifetime is not None and lifetime > _MAX_LIFETIME_SECONDS:
            findings.append(_finding(
                "excessive-lifetime", Severity.LOW,
                f"Cookie '{name}' lives far beyond 365 days",
                detail=f"Declared lifetime is about {lifetime // 86400} days.",
                evidence=evidence, url=url,
                remediation="Use a short expiry and refresh sessions via re-authentication."))
    return findings


@module("cookies", title="Cookie flags and expiry")
def run(ctx: ScanContext) -> list[Finding]:
    result = ctx.get(ctx.target)
    if not result.ok:
        return []  # the headers module already reports unreachable targets
    return analyze_cookies(result.set_cookies, url=result.url)