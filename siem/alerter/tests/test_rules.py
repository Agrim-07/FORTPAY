"""The repo's Sigma rules parse, convert and become the right detection types (no Elasticsearch needed)."""
from pathlib import Path

import pytest

from alerter import rules
from alerter.rules import CountRule, DistinctRule, EventRule, UnsupportedRuleError

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


def by_title(detections, words):
    return next(d for d in detections if words in d.info.title)


def test_every_rule_in_the_repo_loads():
    detections = rules.load(RULES_DIR)
    assert len(detections) == 18                      # 10 correlations + 8 single-event rules (part 7 added 3, part 8 1)
    assert all(d.query for d in detections)


def test_building_blocks_are_not_alerted_on_their_own():
    titles = [d.info.title for d in rules.load(RULES_DIR)]
    assert "FortPay wrong login code" not in titles
    assert "FortPay successful login" not in titles


def test_brute_force_is_a_count_per_ip():
    rule = by_title(rules.load(RULES_DIR), "login code brute force")
    assert isinstance(rule, CountRule)
    assert (rule.group_by, rule.window_seconds, rule.threshold) == (("source.ip",), 300, 10)
    assert rule.query == "(event.action:LOGIN_OTP_FAILED)"
    assert "attack.t1110" in rule.info.tags


def test_impossible_travel_counts_distinct_countries_per_user():
    rule = by_title(rules.load(RULES_DIR), "impossible travel")
    assert isinstance(rule, DistinctRule)
    assert rule.value_field == "source.geo.country_iso_code"
    assert (rule.group_by, rule.window_seconds, rule.threshold) == (("user.id",), 7200, 2)


def test_role_change_is_a_single_event_rule():
    rule = by_title(rules.load(RULES_DIR), "privilege change")
    assert isinstance(rule, EventRule)
    assert rule.query == "event.action:ROLE_CHANGED"
    assert rule.info.level == "high"


BASE = """
title: base
id: 11111111-1111-4111-8111-111111111111
name: base
status: test
logsource: {product: fortpay, service: audit}
detection: {sel: {event.action: X}, condition: sel}
"""


def test_unsupported_correlation_conditions_are_refused():
    lte = """
title: corr
id: 22222222-2222-4222-8222-222222222222
status: test
correlation: {type: event_count, rules: [base], group-by: [source.ip], timespan: 1m, condition: {lte: 3}}
"""
    with pytest.raises(UnsupportedRuleError):
        rules.from_documents([BASE, lte])
