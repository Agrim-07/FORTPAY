package dev.fortpay.auth;

import com.fasterxml.jackson.annotation.JsonInclude;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * The JSON bodies of the /api/auth endpoints (DTO = Data Transfer Object: the shape on the wire).
 * Fits in: Jackson turns JSON into these records; the jakarta.validation annotations are checked by
 * @Valid in AuthController before our code runs, so bad input is rejected at the door.
 */
public final class AuthDtos {

    private static final String SIX_DIGITS = "\\d{6}";

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(max = 80) String displayName) {
    }

    public record CodeRequest(@NotBlank @Email @Size(max = 254) String email) {
    }

    public record VerifyCodeRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Pattern(regexp = SIX_DIGITS) String code) {
    }

    public record MfaRequest(@NotBlank @Size(max = 100) String mfaToken, @NotBlank @Pattern(regexp = SIX_DIGITS) String code) {
    }

    public record RefreshRequest(@NotBlank @Size(max = 100) String refreshToken) {
    }

    public record TotpConfirmRequest(@NotBlank @Pattern(regexp = SIX_DIGITS) String code) {
    }

    public record MessageResponse(String message) {
    }

    /** Null fields are left out of the JSON, so a login answer shows either tokens or mfaRequired. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LoginResponse(
            String accessToken,
            String tokenType,
            Long expiresIn,
            String refreshToken,
            Boolean mfaRequired,
            String mfaToken) {

        static LoginResponse of(TokenPair tokens) {
            return new LoginResponse(tokens.accessToken(), "Bearer", tokens.expiresInSeconds(), tokens.refreshToken(),
                    null, null);
        }

        static LoginResponse mfa(String mfaToken) {
            return new LoginResponse(null, null, null, null, Boolean.TRUE, mfaToken);
        }
    }
}
