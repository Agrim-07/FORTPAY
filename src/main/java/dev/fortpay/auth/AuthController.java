package dev.fortpay.auth;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.auth.AuthDtos.CodeRequest;
import dev.fortpay.auth.AuthDtos.LoginResponse;
import dev.fortpay.auth.AuthDtos.MessageResponse;
import dev.fortpay.auth.AuthDtos.MfaRequest;
import dev.fortpay.auth.AuthDtos.RefreshRequest;
import dev.fortpay.auth.AuthDtos.RegisterRequest;
import dev.fortpay.auth.AuthDtos.VerifyCodeRequest;
import dev.fortpay.common.ClientIp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * HTTP endpoints for logging in. Controllers stay thin: read the request, call AuthService, shape the reply.
 * Fits in: all paths are public in SecurityConfig and rate-limited per IP by WebConfig (part 3: RateLimitInterceptor).
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final MessageResponse CODE_SENT =
            new MessageResponse("If this email can sign in, a 6-digit code is on its way");

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public MessageResponse register(@Valid @RequestBody RegisterRequest body, HttpServletRequest request) {
        auth.register(body.email(), body.displayName(), ClientIp.of(request));
        return CODE_SENT;
    }

    @PostMapping("/otp/request")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public MessageResponse requestCode(@Valid @RequestBody CodeRequest body, HttpServletRequest request) {
        auth.requestCode(body.email(), ClientIp.of(request));
        return CODE_SENT;
    }

    @PostMapping("/otp/verify")
    public LoginResponse verifyCode(@Valid @RequestBody VerifyCodeRequest body, HttpServletRequest request) {
        return switch (auth.verifyCode(body.email(), body.code(), ClientIp.of(request))) {
            case LoginResult.LoggedIn loggedIn -> LoginResponse.of(loggedIn.tokens());
            case LoginResult.MfaRequired mfa -> LoginResponse.mfa(mfa.mfaToken());
        };
    }

    @PostMapping("/mfa/verify")
    public LoginResponse verifyMfa(@Valid @RequestBody MfaRequest body, HttpServletRequest request) {
        return LoginResponse.of(auth.verifyMfa(body.mfaToken(), body.code(), ClientIp.of(request)));
    }

    @PostMapping("/token/refresh")
    public LoginResponse refresh(@Valid @RequestBody RefreshRequest body, HttpServletRequest request) {
        return LoginResponse.of(auth.refresh(body.refreshToken(), ClientIp.of(request)));
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@Valid @RequestBody RefreshRequest body, HttpServletRequest request) {
        auth.logout(body.refreshToken(), ClientIp.of(request));
    }
}
