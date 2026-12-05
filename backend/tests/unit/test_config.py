"""Settings safety: production refuses placeholder secrets copied from .env.example."""
import pytest
from pydantic import ValidationError

from app.core.config import Settings

GOOD = "x" * 48


def make(**kw):
    base = {"ivmp_secret_key": GOOD, "postgres_password": "pw-Real-123", "_env_file": None}
    base.update(kw)
    return Settings(**base)


def test_production_rejects_placeholder_secret_key():
    with pytest.raises(ValidationError, match="ivmp_secret_key"):
        make(ivmp_env="production", ivmp_secret_key="change-me-generate-with-python-secrets-token-urlsafe-48")


def test_production_rejects_placeholder_admin_and_db_password():
    with pytest.raises(ValidationError, match="postgres_password, ivmp_bootstrap_admin_password"):
        make(ivmp_env="production", postgres_password="change-me-strong-password",
             ivmp_bootstrap_admin_password="change-me-admin-password")


def test_development_allows_placeholders_and_production_accepts_real_values():
    assert make(ivmp_env="development", postgres_password="change-me-strong-password").ivmp_env == "development"
    assert make(ivmp_env="production").ivmp_env == "production"


def test_secret_key_minimum_length():
    with pytest.raises(ValidationError):
        make(ivmp_secret_key="short")
