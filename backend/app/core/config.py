"""Application settings loaded from environment variables / .env (never hard-coded)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(REPO_ROOT / ".env", ".env"), extra="ignore")

    postgres_user: str = "ivmp"
    postgres_password: str = ""
    postgres_db: str = "ivmp"
    postgres_host: str = "localhost"
    postgres_port: int = 5433
    database_url_override: str | None = Field(default=None, alias="DATABASE_URL")

    ivmp_env: str = "development"
    ivmp_secret_key: str = Field(min_length=32)
    ivmp_access_token_minutes: int = 30
    ivmp_refresh_token_days: int = 7
    ivmp_cors_origins: str = "http://localhost:5173"
    ivmp_storage_dir: Path = REPO_ROOT / "storage"
    ivmp_model_dir: Path = REPO_ROOT / "ml" / "models"
    ivmp_bootstrap_admin_email: str = "admin@ivmp.local"
    ivmp_bootstrap_admin_password: str | None = None
    ivmp_task_backend: str = "inline"
    ivmp_max_upload_mb: int = 100
    ivmp_lockout_threshold: int = 5
    ivmp_lockout_minutes: int = 15
    ivmp_nvd_on_demand: bool = True
    ivmp_rate_limit_per_minute: int = 120
    redis_url: str = "redis://localhost:6380/0"
    nvd_api_key: str | None = None

    smtp_host: str | None = None
    smtp_port: int = 1025
    smtp_from: str = "ivmp@ivmp.local"
    slack_webhook_url: str | None = None
    jira_base_url: str | None = None
    jira_email: str | None = None
    jira_api_token: str | None = None
    jira_project_key: str | None = None

    @model_validator(mode="after")
    def _no_placeholder_secrets_in_production(self) -> "Settings":
        if self.ivmp_env.lower() == "production":
            bad = [n for n in ("ivmp_secret_key", "postgres_password", "ivmp_bootstrap_admin_password")
                   if "change-me" in (getattr(self, n) or "")]
            if bad:
                raise ValueError(f"placeholder values still set for {', '.join(bad)} – generate real secrets in .env")
        return self

    @property
    def database_url(self) -> str:
        if self.database_url_override:
            return self.database_url_override
        return (f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
                f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}")

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.ivmp_cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
