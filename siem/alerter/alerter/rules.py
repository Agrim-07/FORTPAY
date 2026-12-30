"""Loads Sigma rules and turns them into the three kinds of detection the engine runs.

- EventRule: one matching event is an alert (e.g. a role change). A Sigma "detection" rule that no correlation uses.
- CountRule: Sigma correlation type event_count: N or more matching events per group within a time window.
- DistinctRule: Sigma correlation type value_count: N or more DIFFERENT values of a field per group within a window
  (e.g. two countries for one user = impossible travel).
pySigma parses the YAML (so rules are checked against the Sigma spec) and its Lucene backend writes the Elasticsearch
query string for each detection. Building-block rules referenced by a correlation are not alerted on their own,
which is how the Sigma v2 specification says correlations should behave.
"""
from dataclasses import dataclass
from pathlib import Path

import yaml

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationConditionOperator, SigmaCorrelationRule, SigmaCorrelationType
from sigma.rule import SigmaRule


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    title: str
    level: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class EventRule:
    info: RuleInfo
    query: str


@dataclass(frozen=True)
class CountRule:
    info: RuleInfo
    query: str
    group_by: tuple[str, ...]
    window_seconds: int
    threshold: int


@dataclass(frozen=True)
class DistinctRule:
    info: RuleInfo
    query: str
    group_by: tuple[str, ...]
    window_seconds: int
    threshold: int
    value_field: str


Detection = EventRule | CountRule | DistinctRule


class UnsupportedRuleError(ValueError):
    """A rule uses Sigma features this alerter does not implement (e.g. temporal correlations)."""


def load(rules_dir: str | Path) -> list[Detection]:
    """Every *.yml in the folder; one rule per file."""
    return from_documents([path.read_text(encoding="utf-8") for path in sorted(Path(rules_dir).glob("*.yml"))])


def from_documents(documents: list[str]) -> list[Detection]:
    """Each document is one Sigma rule (YAML text)."""
    queries = _queries(documents)
    collection = SigmaCollection.from_yaml("\n---\n".join(documents))
    collection.resolve_rule_references()
    referenced: set[str] = set()
    detections: list[Detection] = []
    for rule in collection.rules:
        if isinstance(rule, SigmaCorrelationRule):
            bases = [str(ref.rule.id) for ref in rule.rules]
            referenced.update(bases)
            detections.append(_correlation(rule, " OR ".join(f"({queries[base]})" for base in bases)))
    detections += [EventRule(_info(rule), queries[str(rule.id)]) for rule in collection.rules
                   if isinstance(rule, SigmaRule) and str(rule.id) not in referenced]
    return detections


def _queries(documents: list[str]) -> dict[str, str]:
    """Lucene query per detection rule id. Each rule is converted on its own: pySigma's backend skips rules that a
    correlation in the same collection refers to (they are building blocks), but we need their query text."""
    backend = LuceneBackend()
    queries = {}
    for document in documents:
        if "correlation" in yaml.safe_load(document):
            continue                      # correlations have no query of their own: they reuse their rules' queries
        for rule in SigmaCollection.from_yaml(document).rules:
            if isinstance(rule, SigmaRule):
                queries[str(rule.id)] = " OR ".join(backend.convert_rule(rule))
    return queries


def _correlation(rule: SigmaCorrelationRule, query: str) -> Detection:
    condition = rule.condition
    if condition.op != SigmaCorrelationConditionOperator.GTE:
        raise UnsupportedRuleError(f"{rule.title}: only 'gte' conditions are supported")
    common = dict(info=_info(rule), query=query, group_by=tuple(rule.group_by),
                  window_seconds=rule.timespan.seconds, threshold=condition.count)
    if rule.type == SigmaCorrelationType.EVENT_COUNT:
        return CountRule(**common)
    if rule.type == SigmaCorrelationType.VALUE_COUNT:
        return DistinctRule(**common, value_field=condition.fieldref)
    raise UnsupportedRuleError(f"{rule.title}: correlation type {rule.type} is not supported")


def _info(rule) -> RuleInfo:
    level = rule.level.name.lower() if rule.level else "medium"
    tags = tuple(f"{tag.namespace}.{tag.name}" for tag in rule.tags)
    return RuleInfo(str(rule.id), rule.title, level, tags)
