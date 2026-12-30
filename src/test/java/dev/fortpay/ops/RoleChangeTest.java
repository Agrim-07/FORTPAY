package dev.fortpay.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.util.Map;

import org.junit.jupiter.api.Test;

import dev.fortpay.auth.Role;
import dev.fortpay.support.StaffIntegrationTest;

/** Part 4: a role change is a privilege change: audited (SIEM rule fortpay_privilege_change) and effective at once. */
class RoleChangeTest extends StaffIntegrationTest {

    @Test
    void promotionEndsOldSessionsAndTheNewLoginCarriesTheNewRole() throws Exception {
        Staff admin = staff("hr-admin", Role.ADMIN);
        TestUser newHire = signUp("newhire");
        byte[] key = enableAuthenticator(newHire);
        String id = idOf(newHire);

        call(put("/api/ops/users/" + id + "/role"), Map.of("role", "SUPPORT"), admin.bearer(), null, 200);
        call(get("/api/wallet"), null, newHire.bearer(), null, 401);       // old token (role CUSTOMER) is gone

        TestUser asSupport = loginWithAuthenticator(newHire.email(), key);
        call(get("/api/ops/audit").param("userId", id), null, asSupport.bearer(), null, 200);
        String detail = jdbc.sql("SELECT detail FROM audit_events WHERE event = 'ROLE_CHANGED' AND user_id = CAST(:u AS UUID)")
                .param("u", id).query(String.class).single();
        assertThat(detail).contains("from=CUSTOMER").contains("to=SUPPORT").contains("by=" + idOf(admin.user()));
    }

    @Test
    void settingTheSameRoleAgainChangesNothing() throws Exception {
        Staff admin = staff("hr-admin2", Role.ADMIN);
        TestUser customer = signUp("same");
        call(put("/api/ops/users/" + idOf(customer) + "/role"), Map.of("role", "CUSTOMER"), admin.bearer(), null, 200);
        call(get("/api/wallet"), null, customer.bearer(), null, 200);       // nothing changed, session kept
        assertThat(auditRows("ROLE_CHANGED", idOf(customer))).isZero();
    }

    @Test
    void anUnknownRoleIsRejected() throws Exception {
        Staff admin = staff("hr-admin3", Role.ADMIN);
        TestUser customer = signUp("typo");
        call(put("/api/ops/users/" + idOf(customer) + "/role"), Map.of("role", "SUPERUSER"), admin.bearer(), null, 400);
    }
}
