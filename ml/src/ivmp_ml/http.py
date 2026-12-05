"""Small HTTP helper with retries and exponential back-off (synopsis Module 4)."""
from __future__ import annotations

import logging
import time

import httpx

log = logging.getLogger(__name__)
USER_AGENT = "ivmp-research-client/1.0"
RETRY_STATUS = {403, 429, 500, 502, 503, 504}


class FetchError(RuntimeError):
    pass


def get(url: str, *, params: dict | None = None, headers: dict | None = None,
        timeout: float = 60.0, retries: int = 5, backoff: float = 3.0,
        client: httpx.Client | None = None) -> httpx.Response:
    """GET with retries on network errors and retryable HTTP statuses."""
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    own = client is None
    client = client or httpx.Client(follow_redirects=True, timeout=timeout)
    try:
        last_exc: Exception | None = None
        for attempt in range(retries):
            try:
                resp = client.get(url, params=params, headers=hdrs)
                if resp.status_code in (403, 404) and attempt >= 1:
                    raise FetchError(f"HTTP {resp.status_code} from {url} (not retrying)")
                if resp.status_code in RETRY_STATUS:
                    raise FetchError(f"HTTP {resp.status_code} from {url}")
                resp.raise_for_status()
                return resp
            except (httpx.TransportError, FetchError) as exc:
                last_exc = exc
                if "not retrying" in str(exc):
                    raise
                wait = backoff * (2 ** attempt)
                log.warning("fetch failed (%s), retry %d/%d in %.0fs", exc, attempt + 1, retries, wait)
                time.sleep(wait)
        raise FetchError(f"giving up on {url}: {last_exc}")
    finally:
        if own:
            client.close()
