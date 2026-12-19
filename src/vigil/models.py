"""Core data types shared by every module and renderer."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING
from urllib.parse import urljoin

if TYPE_CHECKING:
    from .fetcher import Fetcher, FetchResult


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_rank(severity: Severity) -> int:
    return SEVERITY_ORDER[severity]


def severity_meets(found: Severity, threshold: Severity) -> bool:
    return SEVERITY_ORDER[found] >= SEVERITY_ORDER[threshold]


@dataclass(frozen=True)
class Finding:
    module: str
    rule: str
    severity: Severity
    title: str
    detail: str = ""
    evidence: str = ""
    url: str | None = None
    remediation: str = ""

    @property
    def fingerprint(self) -> str:
        raw = "\x00".join((self.module, self.rule, self.url or "", self.evidence))
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "rule": self.rule,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
            "url": self.url,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanContext:
    target: str
    options: dict = field(default_factory=dict)
    fetcher: "Fetcher | None" = None

    @property
    def timeout(self) -> float:
        return float(self.options.get("timeout", 10.0))

    def resolve(self, url: str) -> str:
        """Absolute URLs pass through; paths join against the target origin."""
        if "://" in url:
            return url
        return urljoin(self.target.rstrip("/") + "/", url.lstrip("/"))

    def get(self, url: str) -> "FetchResult":
        if self.fetcher is None:
            raise RuntimeError("ScanContext has no fetcher attached")
        return self.fetcher.get(self.resolve(url))