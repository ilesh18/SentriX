import base64
from typing import Any, Dict, Optional

from app.core.config import Settings
from app.intelligence.base import ProviderError, request_json_with_retry


class VirusTotalClient:
    """
    Client for the official VirusTotal API v3.
    Supports hash and URL reputation lookups only (never uploads private code).
    """

    def __init__(self, settings: Settings):
        self.base_url = settings.virustotal_api_base_url.rstrip("/")
        self.api_key = settings.virustotal_api_key.strip()

    async def lookup_file_hash(self, sha256_hash: str) -> Dict[str, Any]:
        """Lookup a SHA-256 file hash reputation in VirusTotal."""
        if not self.api_key:
            raise ProviderError("virustotal", "VirusTotal API key not configured.", 401)
        return await request_json_with_retry(
            "GET",
            f"{self.base_url}/files/{sha256_hash}",
            provider="virustotal",
            headers={"x-apikey": self.api_key},
            timeout_seconds=10.0,
        )

    async def lookup_url(self, target_url: str) -> Dict[str, Any]:
        """Lookup a URL reputation in VirusTotal using base64url-encoded ID."""
        if not self.api_key:
            raise ProviderError("virustotal", "VirusTotal API key not configured.", 401)
        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("utf-8").rstrip("=")
        return await request_json_with_retry(
            "GET",
            f"{self.base_url}/urls/{url_id}",
            provider="virustotal",
            headers={"x-apikey": self.api_key},
            timeout_seconds=10.0,
        )

    async def check_connection(self) -> Dict[str, Any]:
        """Perform a lightweight live connection check against VirusTotal."""
        if not self.api_key:
            return {"connected": False, "detail": "VirusTotal API key not configured."}
        try:
            # Known benign EICAR/empty hash or user quota endpoint
            await request_json_with_retry(
                "GET",
                f"{self.base_url}/users/current",
                provider="virustotal",
                headers={"x-apikey": self.api_key},
                timeout_seconds=8.0,
                max_retries=0,
            )
            return {"connected": True}
        except ProviderError as exc:
            return {"connected": False, "detail": exc.detail}
