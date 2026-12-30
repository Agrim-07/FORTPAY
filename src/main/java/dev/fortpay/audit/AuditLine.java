package dev.fortpay.audit;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.LoggingEventBuilder;
import org.springframework.stereotype.Component;

import dev.fortpay.geo.GeoLocator;

/**
 * Part 4: writes one audit event to the "AUDIT" logger as named fields, so the SIEM gets JSON instead of text to parse.
 * Fits in: logback-spring.xml sends the AUDIT logger to logs/audit.json through Spring Boot's ECS (Elastic Common
 * Schema) encoder. The SLF4J "fluent" API (atInfo().addKeyValue(...)) attaches each value as its own field, so a line
 * comes out like {"@timestamp":"...","event":{"action":"LOGIN_OTP_FAILED","outcome":"failure"},"source":{"ip":...}}.
 * Field names follow ECS (event.action, user.id, source.ip, source.geo.*), which is what Kibana and the Sigma rules in
 * siem/rules/ expect. Fields with no value are left out instead of being written as null.
 */
@Component
public class AuditLine {

    /** Name of the logger the SIEM picks out (logback-spring.xml routes it to the audit file). */
    public static final String LOGGER_NAME = "AUDIT";

    private static final Logger log = LoggerFactory.getLogger(LOGGER_NAME);

    private final GeoLocator geo;

    public AuditLine(GeoLocator geo) {
        this.geo = geo;
    }

    /** detail must already be cleaned (one line, short): AuditLog does that. */
    public void write(AuditEvent event, UUID userId, String ip, String detail) {
        LoggingEventBuilder line = log.atInfo().setMessage(text(event, userId, ip, detail));   // the console still shows it all
        for (Map.Entry<String, Object> field : fields(event, userId, ip, detail).entrySet()) {
            line = line.addKeyValue(field.getKey(), field.getValue());
        }
        line.log();
    }

    /** The ECS fields of one event, in a fixed order. Fields with no value are left out. */
    private Map<String, Object> fields(AuditEvent event, UUID userId, String ip, String detail) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("event.action", event.name());
        fields.put("event.category", event.category().ecsName());
        fields.put("event.outcome", event.outcome().ecsName());
        putIfPresent(fields, "user.id", userId == null ? null : userId.toString());
        putIfPresent(fields, "source.ip", ip);
        putIfPresent(fields, "fortpay.detail", detail);
        geo.locate(ip).ifPresent(point -> {
            fields.put("source.geo.country_iso_code", point.countryIsoCode());
            fields.put("source.geo.city_name", point.cityName());
            fields.put("source.geo.location.lat", point.latitude());
            fields.put("source.geo.location.lon", point.longitude());
        });
        return fields;
    }

    private static String text(AuditEvent event, UUID userId, String ip, String detail) {
        return "event=" + event + " user=" + userId + " ip=" + ip + " detail=" + detail;
    }

    private static void putIfPresent(Map<String, Object> fields, String key, String value) {
        if (value != null) {
            fields.put(key, value);
        }
    }
}
