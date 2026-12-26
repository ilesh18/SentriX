import json
from typing import Any, Dict, Optional

from groq import APIConnectionError, APIStatusError, APITimeoutError, AsyncGroq

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class GroqService:
   

    def __init__(self, settings: Settings):
        self.settings = settings
        self.model = settings.groq_model

    def get_key_for_agent(self, agent_role: str) -> str:
        """Return the configured Groq API key for a specific agent role."""
        key_map = {
            "recon": self.settings.groq_api_key_red_1,
            "attack": self.settings.groq_api_key_red_2,
            "sentinel": self.settings.groq_api_key_blue_1,
            "investigator": self.settings.groq_api_key_blue_2,
            "defender": self.settings.groq_api_key_blue_3,
            "forensics": self.settings.groq_api_key_blue_4,
        }
        key = key_map.get(agent_role.lower(), "").strip()
        if key:
            return key
        # Fallback to any configured key if a specific role key is unset
        for candidate in key_map.values():
            if candidate.strip():
                return candidate.strip()
        return ""

    async def complete_json(
        self,
        agent_role: str,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float = 20.0,
    ) -> Dict[str, Any]:
        """Execute a structured JSON completion via Groq."""
        api_key = self.get_key_for_agent(agent_role)
        if not api_key:
            raise RuntimeError(f"Groq API key not configured for agent '{agent_role}'.")

        client = AsyncGroq(api_key=api_key, timeout=timeout_seconds, max_retries=2)
        try:
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={"type": "json_object"},
                temperature=0.2,
            )
            content = response.choices[0].message.content or "{}"
            return json.loads(content)
        except (APITimeoutError, APIConnectionError, APIStatusError) as exc:
            logger.warning("Groq API error for %s: %s", agent_role, exc)
            raise RuntimeError(f"Groq API error: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise RuntimeError("Groq returned invalid JSON.") from exc

    async def check_connection(self) -> Dict[str, Any]:
        """Perform a live connection check against Groq models API."""
        api_key = self.get_key_for_agent("sentinel")
        if not api_key:
            return {"connected": False, "detail": "No Groq API key configured."}
        client = AsyncGroq(api_key=api_key, timeout=8.0, max_retries=0)
        try:
            models = await client.models.list()
            return {
                "connected": True,
                "model": self.model,
                "available_models": len(models.data or []),
            }
        except Exception as exc:
            return {"connected": False, "detail": str(exc)[:200]}
