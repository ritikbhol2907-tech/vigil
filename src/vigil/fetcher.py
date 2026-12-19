"""HTTP fetch layer: one client, per-URL cache, structured errors."""

from __future__ import annotations

import threading
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class FetchResult:
    url: str
    status: int | None  # None when the request failed at transport level
    headers: dict
    set_cookies: list
    body: bytes
    error: str | None = None  # transport error message, None on success

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class Fetcher:
    def __init__(
        self,
        timeout: float = 10.0,
        user_agent: str = "vigil",
        verify: bool = True,
    ) -> None:
        self._client = httpx.Client(
            timeout=timeout,
            headers={"User-Agent": user_agent},
            verify=verify,
            follow_redirects=False,
        )
        self._cache: dict[str, FetchResult] = {}
        self._lock = threading.Lock()

    def get(self, url: str) -> FetchResult:
        with self._lock:
            cached = self._cache.get(url)
        if cached is not None:
            return cached
        result = self._fetch(url)
        with self._lock:
            self._cache.setdefault(url, result)
        return result

    def _fetch(self, url: str) -> FetchResult:
        try:
            response = self._client.get(url)
        except httpx.HTTPError as exc:
            return FetchResult(
                url=url,
                status=None,
                headers={},
                set_cookies=[],
                body=b"",
                error=str(exc) or exc.__class__.__name__,
            )
        return FetchResult(
            url=url,
            status=response.status_code,
            headers={key.lower(): value for key, value in response.headers.items()},
            set_cookies=response.headers.get_list("set-cookie"),
            body=response.content,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Fetcher:
        return self

    def __exit__(self, *exc) -> None:
        self.close()