package dev.fortpay.ops;

import java.time.OffsetDateTime;
import java.util.UUID;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import dev.fortpay.common.ClientIp;
import dev.fortpay.common.CurrentUser;
import dev.fortpay.ops.OpsDtos.AuditPage;
import dev.fortpay.ops.OpsDtos.FreezeRequest;
import dev.fortpay.ops.OpsDtos.RoleRequest;
import dev.fortpay.ops.OpsDtos.SessionsRevoked;
import dev.fortpay.ops.OpsDtos.UserSummary;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * Part 4: the ops API, used by incident responders while they follow a playbook.
 * Who may call it is decided in SecurityConfig, not here: GET needs SUPPORT or ADMIN, everything else ADMIN, and both
 * need a session opened with an authenticator code. Keeping that in one place means a new endpoint added here can't
 * accidentally be left open.
 */
@RestController
@RequestMapping("/api/ops")
public class OpsController {

    private final OpsService ops;

    public OpsController(OpsService ops) {
        this.ops = ops;
    }

    @GetMapping("/users")
    public UserSummary findUser(@RequestParam String email) {
        return ops.findByEmail(email);
    }

    @GetMapping("/audit")
    public AuditPage audit(@RequestParam(required = false) UUID userId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) OffsetDateTime since,
            @RequestParam(required = false) Integer limit) {
        return ops.auditTrail(userId, since, limit);
    }

    @PostMapping("/users/{userId}/freeze")
    public UserSummary freeze(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId,
            @Valid @RequestBody FreezeRequest body, HttpServletRequest request) {
        return ops.freeze(CurrentUser.id(jwt), userId, body.reason(), ClientIp.of(request));
    }

    @PostMapping("/users/{userId}/unfreeze")
    public UserSummary unfreeze(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId, HttpServletRequest request) {
        return ops.unfreeze(CurrentUser.id(jwt), userId, ClientIp.of(request));
    }

    @PostMapping("/users/{userId}/sessions/revoke")
    public SessionsRevoked revokeSessions(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId,
            HttpServletRequest request) {
        return ops.revokeSessions(CurrentUser.id(jwt), userId, ClientIp.of(request));
    }

    @PutMapping("/users/{userId}/role")
    public UserSummary changeRole(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId,
            @Valid @RequestBody RoleRequest body, HttpServletRequest request) {
        return ops.changeRole(CurrentUser.id(jwt), userId, body.role(), ClientIp.of(request));
    }
}
