from typing import Any, Dict

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.integrations.groq_service import GroqService
from app.integrations.virustotal_client import VirusTotalClient
from app.integrations.zap_client import ZapClient
from app.intelligence.base import ProviderError
from app.intelligence.nvd_client import NvdClient

router = APIRouter(prefix="/integrations", tags=["Integrations"])


@router.get(
    "/health",
    summary="Live connection health check for Groq, ZAP, NVD, and VirusTotal",
)
async def integrations_health(
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """
    Perform live connection checks for all external integrations
    without exposing any credentials.
    """
    groq_status = await GroqService(settings).check_connection()
    zap_status = await ZapClient(settings).check_connection()
    vt_status = await VirusTotalClient(settings).check_connection()

    nvd_status: Dict[str, Any]
    try:
        nvd = NvdClient(
            base_url=settings.nvd_api_base_url,
            api_key=settings.nvd_api_key,
        )
        await nvd.lookup_cve("CVE-2021-44228")
        nvd_status = {"connected": True, "api_key_configured": bool(settings.nvd_api_key.strip())}
    except ProviderError as exc:
        nvd_status = {"connected": False, "detail": exc.detail}

    return {
        "groq": groq_status,
        "zap": zap_status,
        "nvd": nvd_status,
        "virustotal": vt_status,
    }
