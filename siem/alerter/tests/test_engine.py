"""Engine logic against canned Elasticsearch answers: thresholds, suppression, single events, impossible travel."""
from datetime import datetime, timedelta, timezone

from alerter.engine import Engine
from alerter.rules import CountRule, DistinctRule, EventRule, RuleInfo

from .fakes import FakeSearch, bucket, groups

NOW = datetime(2026, 12, 29, 10, 5, tzinfo=timezone.utc)
INFO = RuleInfo("rule-1", "Brute force", "high", ("attack.credential-access", "attack.t1110"))
BRUTE = CountRule(INFO, "(event.action:LOGIN_OTP_FAILED)", ("source.ip",), 300, 10)


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


def test_a_group_at_the_threshold_alerts_and_one_below_does_not():
    search = FakeSearch(groups(bucket("203.0.113.9", 10), bucket("203.0.113.10", 9)))
    alerts = Engine(search, "idx", [BRUTE], Clock(NOW)).evaluate()
    assert [a.group for a in alerts] == [{"source.ip": "203.0.113.9"}]
    assert alerts[0].attack_techniques == ["T1110"]
    # the threshold is also pushed into Elasticsearch, so tiny groups never leave the server
    assert search.bodies[0]["aggs"]["groups"]["terms"]["min_doc_count"] == 10


def test_an_ongoing_burst_is_alerted_once_per_window():
    clock = Clock(NOW)
    answer = groups(bucket("203.0.113.9", 12))
    engine = Engine(FakeSearch(answer, answer, answer), "idx", [BRUTE], clock)
    assert len(engine.evaluate()) == 1
    clock.now += timedelta(seconds=30)
    assert engine.evaluate() == []                    # same burst 30 s later: quiet
    clock.now += timedelta(seconds=300)
    assert len(engine.evaluate()) == 1                # window over and still going: alert again


def test_single_events_alert_once_each_and_carry_the_detail():
    rule = EventRule(RuleInfo("rule-2", "Role changed", "high", ("attack.t1098",)), "event.action:ROLE_CHANGED")
    hit = {"_id": "doc-1", "_source": {"@timestamp": "2026-12-29T10:01:00Z", "user": {"id": "u-1"},
                                        "fortpay": {"detail": "by=a-1 from=CUSTOMER to=ADMIN"}}}
    answer = {"hits": {"hits": [hit]}}
    engine = Engine(FakeSearch(answer, answer), "idx", [rule], Clock(NOW))
    first = engine.evaluate()
    assert first[0].notes["detail"] == "by=a-1 from=CUSTOMER to=ADMIN"
    assert engine.evaluate() == []                    # the same document is never alerted twice


def test_single_event_search_continues_where_the_last_run_stopped():
    rule = EventRule(RuleInfo("rule-2", "Role changed", "high", ()), "event.action:ROLE_CHANGED")
    clock = Clock(NOW)
    search = FakeSearch({}, {})
    engine = Engine(search, "idx", [rule], clock)
    engine.evaluate()
    clock.now += timedelta(seconds=30)
    engine.evaluate()
    second_range = search.bodies[1]["query"]["bool"]["filter"][1]["range"]["@timestamp"]
    assert second_range["gt"] == NOW.isoformat()


def login(city, country, lat, lon, at):
    return {"key": country, "doc_count": 1, "latest": {"hits": {"hits": [{"_source": {
        "@timestamp": at, "source": {"geo": {"city_name": city, "country_iso_code": country,
                                             "location": {"lat": lat, "lon": lon}}}}}]}}}


def test_impossible_travel_reports_route_and_speed():
    rule = DistinctRule(RuleInfo("rule-3", "Impossible travel", "high", ("attack.t1078",)),
                        "(event.action:LOGIN_SUCCEEDED)", ("user.id",), 7200, 2, "source.geo.country_iso_code")
    two_countries = bucket("u-7", 2, distinct={"value": 2}, values={"buckets": [
        login("Mumbai", "IN", 19.076, 72.8777, "2026-12-29T09:00:00+00:00"),
        login("Frankfurt", "DE", 50.1109, 8.6821, "2026-12-29T09:40:00+00:00")]})
    one_country = bucket("u-8", 3, distinct={"value": 1}, values={"buckets": []})
    alerts = Engine(FakeSearch(groups(two_countries, one_country)), "idx", [rule], Clock(NOW)).evaluate()
    assert len(alerts) == 1
    notes = alerts[0].notes
    assert notes["route"] == "Mumbai -> Frankfurt"
    assert notes["minutes_apart"] == "40"
    assert 6500 < int(notes["distance_km"]) < 6700
    assert int(notes["implied_speed_kmh"]) > 9000      # ten times an airliner
