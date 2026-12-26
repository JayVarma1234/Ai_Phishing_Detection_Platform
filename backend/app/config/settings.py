"""Application settings, read from environment variables or backend/.env."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_SECRET = "dev-only-secret-change-me-before-deploying"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    environment: str = "development"
    secret_key: str = DEV_SECRET
    access_token_minutes: int = 60 * 8
    database_url: str = "sqlite:///./phishing.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    virustotal_api_key: str = ""
    # Submitting an unknown URL makes it visible to the VirusTotal community.
    virustotal_submit_unknown: bool = False
    safe_browsing_api_key: str = ""

    admin_email: str = ""
    admin_password: str = ""
    static_dir: str = "static"

    @property
    def sqlalchemy_url(self) -> str:
        """Hosts such as Render and Supabase hand out postgres:// URLs."""
        url = self.database_url
        for prefix in ("postgres://", "postgresql://"):
            if url.startswith(prefix):
                return "postgresql+psycopg://" + url[len(prefix):]
        return url

    def validate_for_production(self) -> None:
        if self.environment == "production" and (
            self.secret_key == DEV_SECRET or len(self.secret_key) < 32
        ):
            raise RuntimeError("Set SECRET_KEY to a random value of at least 32 characters.")


@lru_cache
def get_settings() -> Settings:
    return Settings()
