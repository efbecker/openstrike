from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OPENSTRIKE_", env_file=".env", extra="ignore")

    database_url: str
    # Só desligue em desenvolvimento local, sem HTTPS.
    cookie_secure: bool = True
    session_hours: int = 12

    worker_concurrency: int = 3
    max_scans_per_user_hour: int = 60

    # Protege as chaves de API guardadas no banco. O instalador cria. Sem ela, a análise por IA não liga.
    encryption_key: SecretStr | None = None

    # Opcional e gratuita. Com ela, a NVD aceita mais consultas de CVE.
    nvd_api_key: SecretStr | None = None

    # CA interna da empresa (PEM), usada junto com as CAs públicas ao validar certificados.
    extra_ca_file: Path | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
