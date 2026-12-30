package dev.fortpay.geo;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

import org.springframework.core.io.Resource;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.stereotype.Component;

import dev.fortpay.config.FortPayProperties;

/**
 * GeoLocator backed by a CSV of IP ranges: "cidr,country,city,latitude,longitude", one range per line, # for comments.
 * Fits in: loaded once at startup from fortpay.geo.ranges. The default file (geo/demo-ranges.csv) maps the IP blocks
 * that RFC 5737 reserves for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and a few slices of them to
 * made-up places, so tests and the SIEM demo can "log in from Mumbai, then from Frankfurt" without real addresses.
 * CIDR matching is Spring Security's IpAddressMatcher (handles IPv4 and IPv6), not hand-written bit maths.
 * Ranges are checked in file order and the first match wins, so put narrow ranges before wide ones.
 */
@Component
public final class CidrGeoLocator implements GeoLocator {

    /** Column positions in the CSV. */
    private static final int CIDR = 0;
    private static final int COUNTRY = 1;
    private static final int CITY = 2;
    private static final int LATITUDE = 3;
    private static final int LONGITUDE = 4;
    private static final int COLUMNS = 5;

    private record Range(IpAddressMatcher matcher, GeoPoint point) {
    }

    private final List<Range> ranges;

    public CidrGeoLocator(FortPayProperties properties) {
        this.ranges = load(properties.geo().ranges());
    }

    @Override
    public Optional<GeoPoint> locate(String ip) {
        if (ip == null || ip.isBlank()) {
            return Optional.empty();
        }
        try {
            return ranges.stream().filter(range -> range.matcher().matches(ip)).map(Range::point).findFirst();
        } catch (IllegalArgumentException notAnAddress) {   // IpAddressMatcher refuses host names and junk
            return Optional.empty();
        }
    }

    private static List<Range> load(Resource csv) {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(csv.getInputStream(), StandardCharsets.UTF_8))) {
            return reader.lines()
                    .map(String::strip)
                    .filter(line -> !line.isEmpty() && !line.startsWith("#"))
                    .map(CidrGeoLocator::parse)
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException("Can't read the IP ranges file " + csv, e);
        }
    }

    private static Range parse(String line) {
        String[] cells = line.split(",", -1);
        if (cells.length != COLUMNS) {
            throw new IllegalStateException("IP ranges file: expected 5 columns in line: " + line);
        }
        GeoPoint point = new GeoPoint(cells[COUNTRY].strip(), cells[CITY].strip(),
                Double.parseDouble(cells[LATITUDE].strip()), Double.parseDouble(cells[LONGITUDE].strip()));
        return new Range(new IpAddressMatcher(cells[CIDR].strip()), point);
    }
}
