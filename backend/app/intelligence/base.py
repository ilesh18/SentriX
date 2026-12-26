import asyncio
from typing import Any, Dict, Optional

import httpx


class ProviderError(Exception):
    """Raised when an external intelligence provider fails or rate-limits."""

    def __init__(self, provider: str, detail: str, status_code: Optional[int] = None):
        self.provider = provider
        self.detail = detail
        self.status_code = status_code
        super().__init__(detail)


async def request_json_with_retry(
    method: str,
    url: str,
    provider: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_seconds: float = 10.0,
    max_retries: int = 2,
) -> Dict[str, Any]:
    """Execute an HTTPS request with strict timeout and bounded retries."""
    last_error: Optional[Exception] = None
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for attempt in range(max_retries + 1):
            try:
                resp = await client.request(
                    method=method,
                    url=url,
                    json=json_body,
                    params=params,
                    headers=headers,
                )
                if resp.status_code == 429:
                    if attempt < max_retries:
                        await asyncio.sleep(0.5 * (attempt + 1))
                        continue
                    raise ProviderError(provider, "Rate limit exceeded (HTTP 429).", 429)
                if resp.status_code >= 500:
                    if attempt < max_retries:
                        await asyncio.sleep(0.3 * (attempt + 1))
                        continue
                    raise ProviderError(
                        provider,
                        f"Provider returned HTTP {resp.status_code}.",
                        resp.status_code,
                    )
                if resp.status_code >= 400:
                    raise ProviderError(
                        provider,
                        f"Provider rejected request (HTTP {resp.status_code}).",
                        resp.status_code,
                    )
                return resp.json()  # type: ignore[no-any-return]
            except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPError) as exc:
                last_error = exc
                if attempt < max_retries:
                    await asyncio.sleep(0.3 * (attempt + 1))
                    continue
                raise ProviderError(provider, f"Network/timeout error: {exc}") from exc

    raise ProviderError(provider, f"Request failed: {last_error}")
