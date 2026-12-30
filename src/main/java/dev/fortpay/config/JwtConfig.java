package dev.fortpay.config;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

import com.nimbusds.jose.jwk.source.ImmutableSecret;

import dev.fortpay.auth.SessionStillActiveValidator;
import dev.fortpay.auth.TokenService;

/**
 * Creates the JWT encoder (signs access tokens) and decoder (checks them on every request).
 * Fits in: TokenService uses the encoder; Spring Security's resource-server filter uses the decoder.
 * HS256 = HMAC-SHA256 with one shared secret. That is fine while one service both signs and checks;
 * once several services need to check tokens, switch to RS256/ES256 (private key signs, public key checks).
 */
@Configuration
public class JwtConfig {

    private static final String HMAC_SHA256 = "HmacSHA256";

    @Bean
    public JwtEncoder jwtEncoder(SecretKeys keys) {
        SecretKey key = new SecretKeySpec(keys.jwtKey(), HMAC_SHA256);
        return new NimbusJwtEncoder(new ImmutableSecret<>(key));
    }

    /**
     * Part 4: turns a verified token into a Spring "authentication" with one authority from the "role" claim
     * (ROLE_CUSTOMER, ROLE_SUPPORT or ROLE_ADMIN), which is what hasRole(...) in SecurityConfig checks. Without a
     * custom converter Spring would read the "scope" claim instead, which FortPay tokens don't have.
     */
    public static JwtAuthenticationConverter roleAwareConverter() {
        JwtGrantedAuthoritiesConverter roles = new JwtGrantedAuthoritiesConverter();
        roles.setAuthoritiesClaimName(TokenService.ROLE_CLAIM);
        roles.setAuthorityPrefix("ROLE_");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(roles);
        return converter;
    }

    @Bean
    public JwtDecoder jwtDecoder(SecretKeys keys, FortPayProperties properties, SessionStillActiveValidator session) {
        SecretKey key = new SecretKeySpec(keys.jwtKey(), HMAC_SHA256);
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        // Reject tokens that are expired, were issued by someone else (wrong "iss" claim), or (part 3) belong to a
        // session that ended with logout or refresh-token theft (one indexed database lookup).
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(),
                new JwtIssuerValidator(properties.tokens().issuer()),
                session));
        return decoder;
    }
}
