package dev.fortpay.auth;

import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.auth.AuthDtos.TotpConfirmRequest;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * The logged-in user's own profile and MFA settings. Every method acts on the user in the JWT only:
 * there is no user id in any URL here, so there is nothing to tamper with (no IDOR possible).
 * @AuthenticationPrincipal hands us the already-verified Jwt object.
 */
@RestController
@RequestMapping("/api/me")
public class ProfileController {

    private final UserRepository users;
    private final TotpEnrollmentService totpEnrollment;

    public ProfileController(UserRepository users, TotpEnrollmentService totpEnrollment) {
        this.users = users;
        this.totpEnrollment = totpEnrollment;
    }

    @GetMapping
    public User me(@AuthenticationPrincipal Jwt jwt) {
        UUID userId = CurrentUser.id(jwt);
        return users.findById(userId).orElseThrow(() -> ApiException.notFound("user_not_found", "User not found"));
    }

    @PostMapping("/totp/setup")
    public TotpEnrollmentService.TotpSetup startTotp(@AuthenticationPrincipal Jwt jwt) {
        return totpEnrollment.start(CurrentUser.id(jwt));
    }

    @PostMapping("/totp/enable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void enableTotp(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody TotpConfirmRequest body,
            HttpServletRequest request) {
        totpEnrollment.confirm(CurrentUser.id(jwt), body.code(), ClientIp.of(request));
    }
}
