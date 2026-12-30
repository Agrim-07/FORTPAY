package dev.fortpay.geo;

import java.util.Optional;

/**
 * Turns an IP address into a rough location (Dependency Inversion: AuditLog depends on this interface, not on a file
 * format or a vendor).
 * Fits in: CidrGeoLocator is the only implementation in this repo (a small CSV of IP ranges). A real deployment would
 * add one backed by MaxMind's free GeoLite2 database (needs a free account and licence key) without touching AuditLog.
 */
public interface GeoLocator {

    /** Empty when the address is unknown, private (10.x, 192.168.x...) or not an IP at all. */
    Optional<GeoPoint> locate(String ip);
}
