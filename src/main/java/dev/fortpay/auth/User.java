package dev.fortpay.auth;

import java.util.UUID;

/**
 * A FortPay user as the rest of the code sees it. A Java record = an immutable data class:
 * the compiler writes the constructor, getters (id(), email()...), equals, hashCode and toString.
 * Fits in: UserRepository builds these from the users table. Secrets (the TOTP key) are deliberately
 * NOT part of this record, so they can't end up in a JSON response or a log line by accident.
 * Part 4: role (CUSTOMER, SUPPORT, ADMIN) and frozen (an incident responder stopped this account).
 */
public record User(UUID id, String email, String displayName, boolean totpEnabled, Role role, boolean frozen) {
}
