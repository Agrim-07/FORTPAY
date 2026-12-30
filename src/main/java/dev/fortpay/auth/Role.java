package dev.fortpay.auth;

/**
 * Part 4: what a user may do beyond their own wallet. Stored in users.role and copied into the access token.
 * Fits in: SecurityConfig lets SUPPORT and ADMIN read the ops API and only ADMIN change things there.
 * Least privilege: support staff can investigate (read the audit trail) but can't freeze anyone or change roles.
 */
public enum Role {
    CUSTOMER,
    SUPPORT,
    ADMIN;

    /** The Spring Security authority name for this role ("ROLE_ADMIN"); hasRole("ADMIN") checks for it. */
    public String authority() {
        return "ROLE_" + name();
    }
}
