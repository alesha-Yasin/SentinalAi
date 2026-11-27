from pydantic_settings import BaseSettings, SettingsConfigDict


class AgentSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinelai"
    redis_url: str = "redis://localhost:6379/0"
    sensor_id: str = "sensor-01"
    models_dir: str = ""  # trained models; empty = ml/models/ of the repository
    flowmeter_csv_dir: str = "/var/log/cicflowmeter"
    snort_alert_file: str = "/var/log/snort/alert_json.txt"
    high_conf_threshold: float = 0.90
    medium_conf_threshold: float = 0.70
    rollback_minutes: int = 15
    correlation_window_seconds: int = 120
    sentinel_dry_run: bool = True
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    threat_intel_sources: str = "abuseipdb,feodotracker"


settings = AgentSettings()
