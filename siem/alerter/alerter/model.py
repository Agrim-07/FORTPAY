"""The alert record every rule type produces and every notifier consumes."""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    level: str                      # Sigma level: informational, low, medium, high, critical
    tags: tuple[str, ...]           # MITRE ATT&CK tags from the rule, e.g. attack.t1110
    group: dict[str, str]           # what the rule grouped by, e.g. {"source.ip": "203.0.113.9"}
    count: int                      # matching events (or distinct values for value_count rules)
    first_seen: str
    last_seen: str
    fired_at: datetime
    notes: dict[str, str] = field(default_factory=dict)   # extra context, e.g. distance for impossible travel

    @property
    def dedupe_key(self) -> str:
        """Same rule + same group = the same ongoing incident; it is alerted once per suppression window."""
        return self.rule_id + "|" + "|".join(f"{k}={v}" for k, v in sorted(self.group.items()))

    @property
    def attack_techniques(self) -> list[str]:
        return [tag.removeprefix("attack.").upper() for tag in self.tags if tag.startswith("attack.t")]

    def to_document(self) -> dict:
        return {
            "@timestamp": self.fired_at.isoformat(),
            "rule": {"id": self.rule_id, "name": self.title, "level": self.level},
            "threat": {"technique": {"id": self.attack_techniques}},
            "group": self.group,
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "notes": self.notes,
        }

    def summary(self) -> str:
        who = ", ".join(f"{k}={v}" for k, v in self.group.items()) or "single event"
        extra = "".join(f"; {k}: {v}" for k, v in self.notes.items())
        return f"[{self.level.upper()}] {self.title} ({who}; {self.count} events; {self.first_seen} to {self.last_seen}{extra})"
