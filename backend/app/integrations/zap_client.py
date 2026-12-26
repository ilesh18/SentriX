from typing import Any, Dict, List
from urllib.parse import urlparse

from app.core.config import Settings
from app.intelligence.base import ProviderError, request_json_with_retry


class ZapClient:
    """Client for local OWASP ZAP API."""

    def __init__(self, settings: Settings):
        self.base_url = settings.zap_api_url.rstrip("/")
        self.api_key = settings.zap_api_key.strip()

    def _params(self, extra: Dict[str, Any] | None = None) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if self.api_key:
            params["apikey"] = self.api_key
        if extra:
            params.update(extra)
        return params

    async def check_connection(self) -> Dict[str, Any]:
        """Check live connectivity to the local OWASP ZAP instance."""
        try:
            data = await request_json_with_retry(
                "GET",
                f"{self.base_url}/JSON/core/view/version/",
                provider="zap",
                params=self._params(),
                timeout_seconds=5.0,
                max_retries=0,
            )
            return {"connected": True, "version": data.get("version")}
        except ProviderError as exc:
            return {"connected": False, "detail": exc.detail}

    async def get_alerts(self, base_url: str) -> List[Dict[str, Any]]:
        """Retrieve ZAP alerts for an authorised local target."""
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ProviderError("zap", "Invalid target URL.", 400)
        data = await request_json_with_retry(
            "GET",
            f"{self.base_url}/JSON/core/view/alerts/",
            provider="zap",
            params=self._params({"baseurl": base_url}),
            timeout_seconds=10.0,
        )
        return data.get("alerts", []) or []
