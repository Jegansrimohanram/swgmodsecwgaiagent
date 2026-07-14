from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    mongodb_database: str = "security_logs_aosta"
    mongodb_collection: str = "ModSecLogsAosta"
    mongodb_collections: str = "ModSecLogsAosta,OpenRestyAccessLogsAosta,OpenRestyErrorLogsAosta"
    ssh_host: str = "172.232.118.147"
    ssh_user: str = "root"
    ssh_password: str = ""
    ssh_port: int = 22
    analysis_hours: int = 24
    max_documents: int = 250_000
    output_dir: Path = Path("/root")
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", case_sensitive=False)
