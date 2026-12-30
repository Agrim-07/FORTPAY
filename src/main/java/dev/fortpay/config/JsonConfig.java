package dev.fortpay.config;

import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import tools.jackson.databind.cfg.CoercionAction;
import tools.jackson.databind.cfg.CoercionInputShape;
import tools.jackson.databind.type.LogicalType;

/**
 * Makes JSON whole numbers strict (part 3, pentest finding PT-07).
 * The pentest sent "amountPaise": 10.5 and Jackson quietly cut it to 10; it also turned the text "100" into 100 and
 * 1e3 into 1000. For money, silently changing what the client asked for is a bug: a client that wrongly sends rupees
 * with decimals would move a different amount than it meant. Now any whole-number field (int, long and their boxes)
 * accepts only a JSON integer; a decimal, exponent or string is a 400 bad_request, and nothing is rounded.
 * Coercion config is Jackson's per-type switchboard for "what to do when the JSON shape doesn't match the Java type".
 */
@Configuration
public class JsonConfig {

    @Bean
    public JsonMapperBuilderCustomizer strictWholeNumbers() {
        return builder -> builder.withCoercionConfig(LogicalType.Integer, config -> config
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.String, CoercionAction.Fail));
    }
}
