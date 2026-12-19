"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone

from . import __version__, registry
from . import modules as _modules  # noqa: F401  (registration side effect)
from .fetcher import Fetcher
from .models import Finding, ScanContext

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_UNREACHABLE = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vigil",
        description="Modular web recon & vulnerability triage CLI.",
    )
    parser.add_argument(
        "target",
        help="Target URL, e.g. https://example.com or http://localhost:8000",
    )
    parser.add_argument(
        "-f", "--format",
        choices=["json"],
        default="json",
        help="Report format (default: json; md and sarif land in later tasks)",
    )
    parser.add_argument("-o", "--out", metavar="PATH",
                        help="Write the report to PATH instead of stdout")
    parser.add_argument("--modules", metavar="NAMES",
                        help="Comma-separated module allowlist")
    parser.add_argument("--skip", metavar="NAMES",
                        help="Comma-separated module denylist")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                        help="Per-request timeout (default: 10)")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS certificate verification")
    parser.add_argument("--version", action="version", version=f"vigil {__version__}")
    return parser


def build_report(target: str, findings: list[Finding], duration_s: float) -> dict:
    summary = {level: 0 for level in ("info", "low", "medium", "high", "critical")}
    for finding in findings:
        summary[finding.severity.value] += 1
    return {
        "tool": "vigil",
        "version": __version__,
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(duration_s, 3),
        "summary": summary,
        "findings": [finding.to_dict() for finding in findings],
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.target.startswith(("http://", "https://")):
        print("error: target must start with http:// or https://", file=sys.stderr)
        return EXIT_USAGE

    only = ([name.strip() for name in args.modules.split(",") if name.strip()]
            if args.modules else None)
    skip = ({name.strip() for name in args.skip.split(",") if name.strip()}
            if args.skip else set())
    try:
        selected = registry.select(only, skip)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    with Fetcher(timeout=args.timeout, user_agent=f"vigil/{__version__}",
                 verify=not args.insecure) as fetcher:
        ctx = ScanContext(target=args.target,
                          options={"timeout": args.timeout, "insecure": args.insecure},
                          fetcher=fetcher)
        started = time.monotonic()
        findings: list[Finding] = []
        for spec in selected:
            findings.extend(spec.fn(ctx))
        duration_s = time.monotonic() - started

    report = build_report(args.target, findings, duration_s)
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())