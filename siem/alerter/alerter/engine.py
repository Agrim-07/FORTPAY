"""Runs every rule once (evaluate) and returns the alerts that are new. Knows nothing about HTTP or email.

Each rule type knows how to build its search and read the answer (one small function pair per type), so adding a
new Sigma correlation type means adding a pair here, not editing the others (Open/Closed).
"""
from datetime import datetime, timedelta, timezone
from collections.abc import Callable
from typing import Protocol

from . import queries, travel
from .model import Alert
from .rules import CountRule, Detection, DistinctRule, EventRule

STARTUP_LOOKBACK = timedelta(minutes=10)    # after a restart, single events this old are still alerted once
EVENT_SUPPRESSION = timedelta(days=1)       # a single event (by its id) is alerted at most once


class Search(Protocol):
    """What the engine needs from Elasticsearch (search.py implements it; tests use a fake)."""

    def search(self, index: str, body: dict) -> dict: ...


class Engine:
    def __init__(self, search: Search, index: str, detections: list[Detection],
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self._search = search
        self._index = index
        self._detections = detections
        self._now = now
        self._since = now() - STARTUP_LOOKBACK
        self._suppressed_until: dict[str, datetime] = {}

    def evaluate(self) -> list[Alert]:
        until = self._now()
        found: list[Alert] = []
        for detection in self._detections:
            found += self._run(detection, until)
        self._since = until
        return [alert for alert in found if self._first_time(alert, until)]

    def _run(self, detection: Detection, until: datetime) -> list[Alert]:
        match detection:
            case EventRule():
                answer = self._search.search(self._index, queries.event_search(detection, self._since, until))
                return event_alerts(detection, answer, until)
            case CountRule():
                return count_alerts(detection, self._search.search(self._index, queries.count_search(detection, until)), until)
            case DistinctRule():
                answer = self._search.search(self._index, queries.distinct_search(detection, until))
                return distinct_alerts(detection, answer, until)
        raise TypeError(f"unknown detection {detection!r}")

    def _first_time(self, alert: Alert, now: datetime) -> bool:
        """An ongoing burst would match on every run; alert once, then stay quiet for the rule's window."""
        if self._suppressed_until.get(alert.dedupe_key, now) > now:
            return False
        self._suppressed_until[alert.dedupe_key] = now + _suppression(alert, self._detections)
        return True


def _suppression(alert: Alert, detections: list[Detection]) -> timedelta:
    for detection in detections:
        if detection.info.rule_id == alert.rule_id and not isinstance(detection, EventRule):
            return timedelta(seconds=detection.window_seconds)
    return EVENT_SUPPRESSION


def _base(detection: Detection, group: dict, count: int, first: str, last: str, fired_at: datetime,
          notes: dict | None = None) -> Alert:
    info = detection.info
    return Alert(info.rule_id, info.title, info.level, info.tags, group, count, first, last, fired_at, notes or {})


def event_alerts(rule: EventRule, answer: dict, fired_at: datetime) -> list[Alert]:
    alerts = []
    for hit in answer.get("hits", {}).get("hits", []):
        source = hit["_source"]
        group = {"event.id": hit["_id"]}
        group |= {k: v for k, v in (("user.id", source.get("user", {}).get("id")),
                                    ("source.ip", source.get("source", {}).get("ip"))) if v}
        detail = source.get("fortpay", {}).get("detail")
        notes = {"detail": detail} if detail else {}
        alerts.append(_base(rule, group, 1, source["@timestamp"], source["@timestamp"], fired_at, notes))
    return alerts


def _buckets(answer: dict) -> list[dict]:
    return answer.get("aggregations", {}).get("groups", {}).get("buckets", [])


def _group_of(group_by: tuple[str, ...], bucket: dict) -> dict[str, str]:
    keys = bucket["key"] if isinstance(bucket["key"], list) else [bucket["key"]]
    return {field: str(value) for field, value in zip(group_by, keys, strict=True)}


def count_alerts(rule: CountRule, answer: dict, fired_at: datetime) -> list[Alert]:
    return [_base(rule, _group_of(rule.group_by, b), b["doc_count"], b["first"]["value_as_string"],
                  b["last"]["value_as_string"], fired_at)
            for b in _buckets(answer) if b["doc_count"] >= rule.threshold]


def distinct_alerts(rule: DistinctRule, answer: dict, fired_at: datetime) -> list[Alert]:
    alerts = []
    for bucket in _buckets(answer):
        distinct = bucket["distinct"]["value"]
        if distinct < rule.threshold:
            continue
        value_buckets = bucket["values"]["buckets"]
        values = ",".join(str(v["key"]) for v in value_buckets)
        newest = sorted((v["latest"]["hits"]["hits"][0]["_source"] for v in value_buckets),
                        key=lambda event: event["@timestamp"], reverse=True)
        notes = {rule.value_field: values} | (travel.describe(newest[0], newest[1]) if len(newest) >= 2 else {})
        alerts.append(_base(rule, _group_of(rule.group_by, bucket), distinct, bucket["first"]["value_as_string"],
                            bucket["last"]["value_as_string"], fired_at, notes))
    return alerts
