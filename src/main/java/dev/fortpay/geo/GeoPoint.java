package dev.fortpay.geo;

/**
 * Where an IP address is, roughly: country (ISO 3166 two-letter code), city and coordinates.
 * Fits in: AuditLog adds it to every audit line as ECS source.geo.* fields, so the SIEM's "impossible travel" rule
 * can see that one account logged in from two countries an hour apart.
 */
public record GeoPoint(String countryIsoCode, String cityName, double latitude, double longitude) {
}
