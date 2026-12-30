"""Where alerts go. Each notifier has one job; the service sends every alert to all configured ones."""
import json
import smtplib
import sys
from email.message import EmailMessage
from typing import Protocol

import requests

from .model import Alert

TIMEOUT_SECONDS = 10
DISCORD_LIMIT = 1900      # Discord refuses messages over 2000 characters


class Notifier(Protocol):
    def send(self, alert: Alert) -> None: ...


class ConsoleNotifier:
    """One JSON line per alert on stdout: `docker compose logs alerter` shows them."""

    def send(self, alert: Alert) -> None:
        print(json.dumps({"alert": alert.summary(), **alert.to_document()}), file=sys.stdout, flush=True)


class ElasticNotifier:
    """Stores each alert in the alerts index, so Kibana can show alerts next to the raw events."""

    def __init__(self, elastic, index: str):
        self._elastic = elastic
        self._index = index

    def send(self, alert: Alert) -> None:
        self._elastic.index(self._index, alert.to_document())


class EmailNotifier:
    """Plain SMTP. In the demo it goes to Mailpit (http://localhost:8025), so nothing leaves your machine."""

    def __init__(self, host: str, port: int, sender: str, recipient: str):
        self._host, self._port, self._sender, self._recipient = host, port, sender, recipient

    def send(self, alert: Alert) -> None:
        message = EmailMessage()
        message["Subject"] = f"[FortPay SIEM] {alert.level.upper()}: {alert.title}"
        message["From"] = self._sender
        message["To"] = self._recipient
        techniques = ", ".join(alert.attack_techniques) or "none"
        message.set_content(f"{alert.summary()}\n\nMITRE ATT&CK: {techniques}\nRule id: {alert.rule_id}\n"
                            f"Playbooks: docs/security/playbooks/\n")
        with smtplib.SMTP(self._host, self._port, timeout=TIMEOUT_SECONDS) as smtp:
            smtp.send_message(message)


class DiscordNotifier:
    """Posts to a Discord channel webhook (optional: set DISCORD_WEBHOOK_URL). Not used in the local demo."""

    def __init__(self, webhook_url: str):
        self._url = webhook_url

    def send(self, alert: Alert) -> None:
        requests.post(self._url, json={"content": alert.summary()[:DISCORD_LIMIT]}, timeout=TIMEOUT_SECONDS)


class FanOut:
    """Sends to every notifier; one broken channel (mail server down) must not stop the others."""

    def __init__(self, notifiers: list[Notifier]):
        self._notifiers = notifiers

    def send(self, alert: Alert) -> None:
        for notifier in self._notifiers:
            try:
                notifier.send(alert)
            except (OSError, requests.RequestException, RuntimeError) as error:
                print(f"notifier {type(notifier).__name__} failed: {error}", file=sys.stderr, flush=True)
