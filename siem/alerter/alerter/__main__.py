"""Command line: python -m alerter setup | run | once | check-rules

setup        creates the index template (field types: ip, geo_point, keyword) before Filebeat writes anything
run          evaluates every rule every INTERVAL_SECONDS, forever (the Docker service)
once         one evaluation, prints the alerts (handy while writing a rule)
check-rules  parses and converts every rule, prints its query (CI runs this; no Elasticsearch needed)
"""
import json
import sys
import time
from pathlib import Path

from . import rules
from .config import Settings
from .engine import Engine
from .notify import ConsoleNotifier, DiscordNotifier, ElasticNotifier, EmailNotifier, FanOut
from .search import Elastic

TEMPLATE = Path(__file__).with_name("index_template.json")
HEALTH_WAIT_SECONDS = 120


def _notifiers(settings: Settings, elastic: Elastic) -> FanOut:
    channels = [ConsoleNotifier(), ElasticNotifier(elastic, settings.alerts_index)]
    if settings.smtp_host:
        channels.append(EmailNotifier(settings.smtp_host, settings.smtp_port, settings.alert_from, settings.alert_to))
    if settings.discord_webhook_url:
        channels.append(DiscordNotifier(settings.discord_webhook_url))
    return FanOut(channels)


def _wait_for(elastic: Elastic) -> None:
    deadline = time.monotonic() + HEALTH_WAIT_SECONDS
    while not elastic.healthy():
        if time.monotonic() > deadline:
            sys.exit("Elasticsearch did not become healthy")
        time.sleep(2)


def main(command: str) -> None:
    settings = Settings.from_env()
    detections = rules.load(settings.rules_dir)
    if command == "check-rules":
        for detection in detections:
            print(f"{type(detection).__name__:13} {detection.info.title}\n              {detection.query}")
        return
    elastic = Elastic(settings.es_url)
    _wait_for(elastic)
    if command == "setup":
        elastic.put_index_template("fortpay-audit", json.loads(TEMPLATE.read_text(encoding="utf-8")))
        print("index template fortpay-audit installed")
        return
    engine, notifier = Engine(elastic, settings.events_index, detections), _notifiers(settings, elastic)
    print(f"alerter: {len(detections)} rules loaded, checking every {settings.interval_seconds} s", flush=True)
    while True:
        for alert in engine.evaluate():
            notifier.send(alert)
        if command == "once":
            return
        time.sleep(settings.interval_seconds)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "run")
