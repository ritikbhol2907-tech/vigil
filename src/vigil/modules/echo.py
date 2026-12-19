"""Scaffold module proving registry and CLI wiring. Replaced in Task 8."""

from __future__ import annotations

from ..models import Finding, ScanContext, Severity
from ..registry import module


@module("echo", title="Scaffold echo (placeholder)")
def echo(ctx: ScanContext) -> list[Finding]:
    return [
        Finding(
            module="echo",
            rule="scaffold-alive",
            severity=Severity.INFO,
            title="vigil scaffold is wired end to end",
            detail=f"Target recorded: {ctx.target}",
            evidence="echo",
            url=ctx.target,
        )
    ]