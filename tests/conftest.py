"""Shared pytest fixtures: one vulnerable fixture app per test session."""

from __future__ import annotations

import pytest

from fixture_app import FixtureServer


@pytest.fixture(scope="session")
def fixture_app():
    server = FixtureServer()
    server.start()
    yield server
    server.stop()