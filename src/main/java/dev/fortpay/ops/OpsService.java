package dev.fortpay.ops;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.audit.AuditEvent;
import dev.fortpay.audit.AuditLog;
import dev.fortpay.auth.Role;
import dev.fortpay.auth.TokenService;
import dev.fortpay.common.ApiException;
import dev.fortpay.common.EmailAddress;
import dev.fortpay.common.Times;
import dev.fortpay.ops.OpsDtos.AuditPage;
import dev.fortpay.ops.OpsDtos.SessionsRevoked;
import dev.fortpay.ops.OpsDtos.UserSummary;

/**
 * Part 4 (Module 5): what an incident responder can do, as used by the playbooks in docs/security/playbooks/.
 * Fits in: OpsController (ADMIN/SUPPORT + authenticator code, enforced in SecurityConfig) -> this service ->
 * OpsRepository, TokenService, AuditLog. Every change writes an audit row about the TARGET user with "by=<admin id>"
 * in the detail, so the trail answers both "what happened to this account" and "what did this admin do".
 * Rules that keep the ops API itself from becoming an attack path:
 * - an admin can't freeze, unfreeze or change the role of their OWN account (no self-escalation, no locking yourself
 *   out by mistake during an incident);
 * - a freeze and a role change both end every session of the target, so the change takes effect on the next request;
 * - every role change, including a downgrade, is a ROLE_CHANGED event that the SIEM alerts on (rule
 *   fortpay_privilege_change).
 */
@Service
public class OpsService {

    private static final int MAX_AUDIT_ROWS = 200;
    private static final Duration DEFAULT_AUDIT_WINDOW = Duration.ofDays(7);

    private final OpsRepository repository;
    private final TokenService tokens;
    private final AuditLog audit;
    private final Clock clock;

    public OpsService(OpsRepository repository, TokenService tokens, AuditLog audit, Clock clock) {
        this.repository = repository;
        this.tokens = tokens;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public UserSummary findByEmail(String rawEmail) {
        return repository.findByEmail(EmailAddress.normalize(rawEmail)).orElseThrow(OpsService::noSuchUser);
    }

    @Transactional
    public UserSummary freeze(UUID adminId, UUID targetId, String reason, String ip) {
        refuseSelf(adminId, targetId);
        requireUser(targetId);
        if (repository.freeze(targetId, reason, Times.now(clock))) {
            int revoked = tokens.revokeAllSessionsOf(targetId);
            audit.record(AuditEvent.ACCOUNT_FROZEN, targetId, ip, "by=" + adminId + " sessions=" + revoked + " reason=" + reason);
        }
        return requireUser(targetId);
    }

    @Transactional
    public UserSummary unfreeze(UUID adminId, UUID targetId, String ip) {
        refuseSelf(adminId, targetId);
        requireUser(targetId);
        if (repository.isClosed(targetId)) {
            throw ApiException.conflict("account_closed", "The customer closed this account; it can't be reopened");
        }
        if (repository.unfreeze(targetId)) {
            audit.record(AuditEvent.ACCOUNT_UNFROZEN, targetId, ip, "by=" + adminId);
        }
        return requireUser(targetId);
    }

    @Transactional
    public SessionsRevoked revokeSessions(UUID adminId, UUID targetId, String ip) {
        requireUser(targetId);
        int revoked = tokens.revokeAllSessionsOf(targetId);
        audit.record(AuditEvent.SESSIONS_REVOKED, targetId, ip, "by=" + adminId + " tokens=" + revoked);
        return new SessionsRevoked(targetId, revoked);
    }

    @Transactional
    public UserSummary changeRole(UUID adminId, UUID targetId, Role role, String ip) {
        refuseSelf(adminId, targetId);
        Role before = repository.changeRole(targetId, role).orElseThrow(OpsService::noSuchUser);
        if (before != role) {
            tokens.revokeAllSessionsOf(targetId);
            audit.record(AuditEvent.ROLE_CHANGED, targetId, ip, "by=" + adminId + " from=" + before + " to=" + role);
        }
        return requireUser(targetId);
    }

    @Transactional(readOnly = true)
    public AuditPage auditTrail(UUID userId, OffsetDateTime since, Integer limit) {
        OffsetDateTime from = since != null ? since : Times.now(clock).minus(DEFAULT_AUDIT_WINDOW);
        int rows = limit == null ? MAX_AUDIT_ROWS : Math.clamp(limit, 1, MAX_AUDIT_ROWS);
        return new AuditPage(repository.auditTrail(userId, from, rows));
    }

    private UserSummary requireUser(UUID id) {
        return repository.findById(id).orElseThrow(OpsService::noSuchUser);
    }

    private static void refuseSelf(UUID adminId, UUID targetId) {
        if (adminId.equals(targetId)) {
            throw ApiException.forbidden("not_on_yourself", "Ask another admin to change your own account");
        }
    }

    private static ApiException noSuchUser() {
        return ApiException.notFound("user_not_found", "No user with that id or email");
    }
}
