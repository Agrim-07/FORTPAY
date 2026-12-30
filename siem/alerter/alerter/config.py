"""Settings, read once from environment variables so the same image runs in Docker and in tests."""
import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    es_url: str = "http://localhost:9200"
    events_index: str = "fortpay-audit-*"       # where Filebeat writes the audit lines
    alerts_index: str = "fortpay-alerts"         # where fired alerts are stored for Kibana
    rules_dir: str = "rules"
    interval_seconds: int = 30                   # how often every rule is evaluated
    smtp_host: str = ""                          # empty = no email alerts
    smtp_port: int = 1025
    alert_from: str = "siem@fortpay.local"
    alert_to: str = "security@fortpay.local"
    discord_webhook_url: str = field(default="", repr=False)   # a secret: never printed

    @staticmethod
    def from_env() -> "Settings":
        env = os.environ
        return Settings(
            es_url=env.get("ES_URL", Settings.es_url),
            events_index=env.get("EVENTS_INDEX", Settings.events_index),
            alerts_index=env.get("ALERTS_INDEX", Settings.alerts_index),
            rules_dir=env.get("RULES_DIR", Settings.rules_dir),
            interval_seconds=int(env.get("INTERVAL_SECONDS", Settings.interval_seconds)),
            smtp_host=env.get("SMTP_HOST", Settings.smtp_host),
            smtp_port=int(env.get("SMTP_PORT", Settings.smtp_port)),
            alert_from=env.get("ALERT_FROM", Settings.alert_from),
            alert_to=env.get("ALERT_TO", Settings.alert_to),
            discord_webhook_url=env.get("DISCORD_WEBHOOK_URL", ""),
        )
