package dev.fortpay.privacy;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Part 8: the customer's own privacy rights. No id in any URL: always the user in the token. */
@RestController
@RequestMapping("/api/me")
public class PrivacyController {

    public record CloseAccount(@NotBlank @Size(max = 254) String confirmEmail) {
    }

    private final DataExportService exports;
    private final AccountClosureService closures;

    public PrivacyController(DataExportService exports, AccountClosureService closures) {
        this.exports = exports;
        this.closures = closures;
    }

    @GetMapping("/export")
    public DataExport export(@AuthenticationPrincipal Jwt jwt, HttpServletRequest request) {
        return exports.export(CurrentUser.id(jwt), ClientIp.of(request));
    }

    @PostMapping("/close")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void close(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody CloseAccount body,
            @RequestHeader(name = "X-Step-Up-Code", required = false) String authenticatorCode, HttpServletRequest request) {
        closures.close(CurrentUser.id(jwt), body.confirmEmail(), authenticatorCode, ClientIp.of(request));
    }
}
