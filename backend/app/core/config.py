from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralised application configuration loaded from environment variables."""

    app_name: str = Field(default="SENTRIX", description="Application name")
    app_env: str = Field(default="development", description="Runtime environment")
    debug: bool = Field(default=False, description="Enable debug mode")
    api_v1_prefix: str = Field(default="/api/v1", description="API v1 route prefix")

    backend_host: str = Field(default="127.0.0.1", description="Bind host")
    backend_port: int = Field(default=8000, description="Bind port")
    cors_origins: List[str] = Field(
        default=["http://localhost:5173", "http://127.0.0.1:5173"],
        description="Allowed CORS origins",
    )

    database_url: str = Field(
        default="sqlite:///./sentrix.db",
        description="SQLAlchemy database URL (SQLite default, PostgreSQL compatible)",
    )

    # Security & Archive Ingestion Limits
    max_upload_size_mb: int = Field(
        default=50, ge=1, le=500, description="Maximum allowed archive upload size in MB"
    )
    max_extracted_size_mb: int = Field(
        default=200, ge=1, le=2000, description="Maximum allowed extracted size in MB (ZIP bomb guard)"
    )
    max_file_count: int = Field(
        default=5000, ge=10, le=50000, description="Maximum number of files allowed in an archive"
    )
    max_directory_depth: int = Field(
        default=20, ge=2, le=100, description="Maximum directory nesting depth allowed"
    )
    upload_staging_dir: str = Field(
        default="./uploads", description="Isolated staging directory for untrusted uploads"
    )

    # External Vulnerability Intelligence
    osv_api_base_url: str = Field(
        default="https://api.osv.dev/v1", description="OSV.dev API base URL"
    )
    nvd_api_base_url: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0",
        description="NIST NVD CVE API v2.0 base URL",
    )
    nvd_api_key: str = Field(
        default="", description="Optional NIST NVD API key for higher rate limits"
    )
    intelligence_cache_ttl_hours: int = Field(
        default=24, ge=1, le=720, description="Cache TTL in hours for external intelligence"
    )

    # Groq LLM Configuration (Exclusive LLM Provider)
    llm_provider: str = Field(default="groq", description="Exclusive LLM provider")
    groq_model: str = Field(
        default="llama-3.3-70b-versatile", description="Groq model identifier"
    )
    groq_api_key_red_1: str = Field(default="", description="Groq key for Recon Agent")
    groq_api_key_red_2: str = Field(default="", description="Groq key for Attack Agent")
    groq_api_key_blue_1: str = Field(default="", description="Groq key for Sentinel Agent")
    groq_api_key_blue_2: str = Field(default="", description="Groq key for Investigator Agent")
    groq_api_key_blue_3: str = Field(default="", description="Groq key for Defender Agent")
    groq_api_key_blue_4: str = Field(default="", description="Groq key for Forensics Agent")

    # OWASP ZAP DAST Configuration
    zap_api_url: str = Field(default="http://127.0.0.1:8080", description="Local ZAP API URL")
    zap_api_key: str = Field(default="", description="Local ZAP API key")

    # VirusTotal Threat Intelligence
    virustotal_api_base_url: str = Field(
        default="https://www.virustotal.com/api/v3", description="VirusTotal API v3 base URL"
    )
    virustotal_api_key: str = Field(default="", description="VirusTotal API key")

    # Local Reverse Proxy Enforcement
    proxy_admin_url: str = Field(
        default="", description="Authorized local reverse proxy admin URL (e.g. http://127.0.0.1:8081)"
    )
    proxy_admin_token: str = Field(
        default="", description="Bearer token for reverse proxy admin endpoints"
    )

    model_config = SettingsConfigDict(
        env_file="../.env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
