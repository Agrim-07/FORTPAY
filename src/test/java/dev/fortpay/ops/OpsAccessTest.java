package dev.fortpay.ops;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.util.Map;

import org.junit.jupiter.api.Test;

import dev.fortpay.auth.Role;
import dev.fortpay.support.StaffIntegrationTest;

/**
 * Part 4: who may use the ops API. The ops API can freeze any account and hand out roles, so it is the most valuable
 * target in FortPay after the ledger itself (threat T60 in the threat model).
 */
class OpsAccessTest extends StaffIntegrationTest {

    @Test
    void customersAndAnonymousCallersAreRefused() throws Exception {
        TestUser customer = signUp("curious");
        call(get("/api/ops/users").param("email", customer.email()), null, null, null, 401);
        call(get("/api/ops/users").param("email", customer.email()), null, customer.bearer(), null, 403);
        call(put("/api/ops/users/" + idOf(customer) + "/role"), Map.of("role", "ADMIN"), customer.bearer(), null, 403);
    }

    @Test
    void anAdminWithoutAnAuthenticatorCodeInThisSessionIsRefused() throws Exception {
        Staff admin = staff("admin-nomfa", Role.ADMIN);
        TestUser emailCodeOnly = loginWithEmailCodeAndSkipAuthenticator(admin);
        call(get("/api/ops/users").param("email", admin.user().email()), null, emailCodeOnly.bearer(), null, 403);
    }

    @Test
    void supportCanReadButNotChangeAnything() throws Exception {
        Staff support = staff("support", Role.SUPPORT);
        TestUser customer = signUp("customer");
        call(get("/api/ops/users").param("email", customer.email()), null, support.bearer(), null, 200);
        call(get("/api/ops/audit").param("userId", idOf(customer)), null, support.bearer(), null, 200);
        call(post("/api/ops/users/" + idOf(customer) + "/freeze"), Map.of("reason", "test"), support.bearer(), null, 403);
    }

    @Test
    void anAdminCantChangeTheirOwnAccount() throws Exception {
        Staff admin = staff("admin-self", Role.ADMIN);
        String self = idOf(admin.user());
        call(put("/api/ops/users/" + self + "/role"), Map.of("role", "CUSTOMER"), admin.bearer(), null, 403);
        call(post("/api/ops/users/" + self + "/freeze"), Map.of("reason", "oops"), admin.bearer(), null, 403);
    }

    /**
     * A user with an authenticator always gets the MFA step, so "email code only" can't happen through the API for
     * them. To get such a token we switch the authenticator off in the database for one login (an admin who never set
     * one up is in the same position).
     */
    private TestUser loginWithEmailCodeAndSkipAuthenticator(Staff admin) throws Exception {
        jdbc.sql("UPDATE users SET totp_enabled = FALSE WHERE email = :email").param("email", admin.user().email()).update();
        return loginWithEmailCode(admin.user().email());
    }
}
