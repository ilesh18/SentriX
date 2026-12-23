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

    max_upload_size_mb: int = Field(
        default=50, ge=1, le=500, description="Maximum allowed archive upload size in MB"
    )
    upload_staging_dir: str = Field(
        default="./uploads", description="Isolated staging directory for untrusted uploads"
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
