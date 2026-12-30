from alerter.travel import describe, distance_km


def test_known_distance():
    # Mumbai to Delhi is about 1,150 km in a straight line
    assert 1100 < distance_km(19.076, 72.8777, 28.6139, 77.209) < 1200


def test_events_without_coordinates_give_no_notes():
    assert describe({"@timestamp": "2026-12-29T10:00:00+00:00"}, {"@timestamp": "2026-12-29T09:00:00+00:00"}) == {}
