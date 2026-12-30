"""Builds the Elasticsearch search bodies for each rule type. Pure functions: no network, easy to unit test."""
from datetime import datetime

from .rules import CountRule, DistinctRule, EventRule

MAX_GROUPS = 100          # most groups (IPs, users) one rule reports per run
MAX_EVENTS = 100          # most single events one EventRule reports per run
TIMESTAMP = "@timestamp"


def _filter(query: str, since: datetime, until: datetime) -> dict:
    return {"bool": {"filter": [
        {"query_string": {"query": query}},
        {"range": {TIMESTAMP: {"gt": since.isoformat(), "lte": until.isoformat()}}},
    ]}}


def _group_agg(group_by: tuple[str, ...], min_count: int) -> dict:
    """terms for one field, multi_terms for several; min_doc_count drops groups below the threshold inside ES."""
    if len(group_by) == 1:
        return {"terms": {"field": group_by[0], "size": MAX_GROUPS, "min_doc_count": min_count}}
    return {"multi_terms": {"terms": [{"field": f} for f in group_by], "size": MAX_GROUPS, "min_doc_count": min_count}}


def _time_range_aggs() -> dict:
    return {"first": {"min": {"field": TIMESTAMP}}, "last": {"max": {"field": TIMESTAMP}}}


def event_search(rule: EventRule, since: datetime, until: datetime) -> dict:
    return {"size": MAX_EVENTS, "sort": [{TIMESTAMP: "asc"}], "query": _filter(rule.query, since, until)}


def count_search(rule: CountRule, until: datetime) -> dict:
    since = until.timestamp() - rule.window_seconds
    group = _group_agg(rule.group_by, rule.threshold)
    group["aggs"] = _time_range_aggs()
    return {"size": 0, "query": _filter(rule.query, datetime.fromtimestamp(since, until.tzinfo), until),
            "aggs": {"groups": group}}


def distinct_search(rule: DistinctRule, until: datetime) -> dict:
    since = until.timestamp() - rule.window_seconds
    group = _group_agg(rule.group_by, 1)                   # threshold is on DISTINCT values, checked after
    group["aggs"] = _time_range_aggs() | {
        "distinct": {"cardinality": {"field": rule.value_field}},
        # each distinct value with its newest event, so the alert can say "Mumbai -> Frankfurt, 40 minutes"
        "values": {"terms": {"field": rule.value_field, "size": 10},
                   "aggs": {"latest": {"top_hits": {"size": 1, "sort": [{TIMESTAMP: "desc"}],
                                                    "_source": ["@timestamp", "source.geo"]}}}},
    }
    return {"size": 0, "query": _filter(rule.query, datetime.fromtimestamp(since, until.tzinfo), until),
            "aggs": {"groups": group}}
