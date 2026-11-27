from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinelai"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str = "change-me"
    jwt_expire_minutes: int = 480
    cors_origins: list[str] = ["http://localhost:5173"]

    high_conf_threshold: float = 0.90
    medium_conf_threshold: float = 0.70
    rollback_minutes: int = 15
    correlation_window_seconds: int = 120
    sentinel_dry_run: bool = True


settings = Settings()
