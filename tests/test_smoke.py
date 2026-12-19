"""Smoke tests for the scaffold: registry, fingerprint, CLI wiring."""

from __future__ import annotations

import json

import pytest

from vigil import cli, registry
from vigil.models import Finding, Severity


def test_echo_module_registered():
    names = registry.names()
    assert "echo" in names
    assert names.count("echo") == 1


def test_fingerprint_stable_and_sensitive():
    base = {"module": "echo", "rule": "r", "severity": Severity.INFO, "title": "t"}
    a = Finding(evidence="x", **base)
    b = Finding(evidence="x", **base)
    c = Finding(evidence="y", **base)
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint != c.fingerprint


def test_cli_json_report(capsys):
    code = cli.main(["http://example.invalid", "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["tool"] == "vigil"
    assert report["target"] == "http://example.invalid"
    # Other registered modules (headers) also run; example.invalid is
    # unreachable so they contribute their own info findings.
    rules = [f["rule"] for f in report["findings"]]
    assert "scaffold-alive" in rules
    assert report["summary"]["info"] >= 1


def test_cli_rejects_non_http_target(capsys):
    code = cli.main(["example.invalid"])
    assert code == 2
    assert "http" in capsys.readouterr().err


def test_cli_rejects_unknown_module(capsys):
    code = cli.main(["http://example.invalid", "--modules", "nope"])
    assert code == 2
    assert "unknown module" in capsys.readouterr().err


def test_cli_version():
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0