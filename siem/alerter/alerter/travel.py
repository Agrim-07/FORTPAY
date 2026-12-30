"""Distance and speed between two logins, added to impossible-travel alerts so a human can judge them quickly."""
from datetime import datetime
from math import asin, cos, radians, sin, sqrt

EARTH_RADIUS_KM = 6371.0
SECONDS_PER_HOUR = 3600.0
MIN_HOURS = 1 / 60        # treat logins less than a minute apart as one minute apart (no division by zero)


def distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance with the haversine formula (straight line over the Earth's surface)."""
    dlat, dlon = radians(lat2 - lat1), radians(lon2 - lon1)
    a = sin(dlat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2
    return 2 * EARTH_RADIUS_KM * asin(sqrt(a))


def describe(newer: dict, older: dict) -> dict[str, str]:
    """newer/older: _source of two login events (with source.geo). Empty if either has no coordinates."""
    try:
        a, b = newer["source"]["geo"], older["source"]["geo"]
        km = distance_km(a["location"]["lat"], a["location"]["lon"], b["location"]["lat"], b["location"]["lon"])
    except KeyError:
        return {}
    hours = max(MIN_HOURS, (_time(newer) - _time(older)).total_seconds() / SECONDS_PER_HOUR)
    return {
        "route": f"{b.get('city_name', '?')} -> {a.get('city_name', '?')}",
        "distance_km": f"{km:.0f}",
        "minutes_apart": f"{hours * 60:.0f}",
        "implied_speed_kmh": f"{km / hours:.0f}",   # an airliner cruises at about 900 km/h
    }


def _time(event: dict) -> datetime:
    return datetime.fromisoformat(event["@timestamp"])
