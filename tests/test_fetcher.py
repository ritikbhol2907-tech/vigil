"""Fetcher and ScanContext tests. Everything runs against the local fixture app."""

from __future__ import annotations

import pytest

from fixture_app import FixtureHandler

from vigil.fetcher import Fetcher
from vigil.models import ScanContext


def test_get_basic(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        result = fetcher.get(fixture_app.url + "/")
    assert result.ok
    assert result.status == 200
    assert "content-security-policy" in result.headers
    assert len(result.set_cookies) == 2
    assert b"password=hunter2fixture" in result.body


def test_get_caches_per_url(fixture_app):
    url = fixture_app.url + "/?cache-probe=1"
    with Fetcher(timeout=5) as fetcher:
        first = fetcher.get(url)
        second = fetcher.get(url)
    assert first is second
    assert FixtureHandler.hits.count("/?cache-probe=1") == 1


def test_timeout_returns_error_object(fixture_app):
    with Fetcher(timeout=0.5) as fetcher:
        result = fetcher.get(fixture_app.url + "/slow")
    assert not result.ok
    assert result.status is None
    assert result.error


def test_dead_host_returns_error_object():
    with Fetcher(timeout=2) as fetcher:
        result = fetcher.get("http://127.0.0.1:9/")
    assert not result.ok
    assert result.status is None
    assert result.error


def test_scan_context_resolves_relative_paths(fixture_app):
    with Fetcher(timeout=5) as fetcher:
        ctx = ScanContext(target=fixture_app.url, fetcher=fetcher)
        assert ctx.resolve("/swagger.json") == fixture_app.url + "/swagger.json"
        assert ctx.resolve("https://other.example/x") == "https://other.example/x"
        result = ctx.get("/swagger.json")
    assert result.ok
    assert b"openapi" in result.body


def test_scan_context_without_fetcher_raises():
    ctx = ScanContext(target="http://example.invalid")
    with pytest.raises(RuntimeError):
        ctx.get("/")