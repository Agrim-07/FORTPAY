package dev.fortpay.ledger;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.transaction.support.TransactionTemplate;

import dev.fortpay.support.IntegrationTest;

/**
 * Defence in depth: even if Java code had a bug (or someone ran SQL by hand), PostgreSQL itself refuses
 * an unbalanced entry, a negative wallet, and any edit of history.
 */
class DatabaseGuardsTest extends IntegrationTest {

    @Autowired
    private JdbcClient jdbc;
    @Autowired
    private TransactionTemplate tx;
    @Autowired
    private LedgerRepository ledger;

    @Test
    void unbalancedEntryFailsAtCommit() throws Exception {
        UUID wallet = ledger.walletIdOf(userId(signUp("victim"))).orElseThrow();
        assertThatThrownBy(() -> tx.executeWithoutResult(status -> {
            UUID entry = UUID.randomUUID();
            jdbc.sql("INSERT INTO journal_entries (id, kind, amount_paise, created_at) VALUES (:id, 'TOPUP', 500, now())")
                    .param("id", entry).update();
            jdbc.sql("INSERT INTO postings (entry_id, account_id, delta_paise, created_at) VALUES (:e, :a, 500, now())")
                    .param("e", entry).param("a", wallet).update();    // money from nowhere: only one leg
        })).isInstanceOf(TransactionSystemException.class)       // the deferred trigger fires at COMMIT
                .rootCause().hasMessageContaining("unbalanced");
    }

    @Test
    void walletCanNotGoNegativeEvenWithDirectSql() throws Exception {
        UUID wallet = ledger.walletIdOf(userId(signUp("broke"))).orElseThrow();
        assertThatThrownBy(() -> jdbc.sql("UPDATE accounts SET balance_paise = -1 WHERE id = :id").param("id", wallet).update())
                .isInstanceOf(DataAccessException.class).hasMessageContaining("wallet_never_negative");
    }

    @Test
    void historyIsAppendOnly() throws Exception {
        TestUser user = signUp("historian");
        topUp(user, 1_000);
        assertThatThrownBy(() -> jdbc.sql("UPDATE postings SET delta_paise = 999999").update())
                .isInstanceOf(DataAccessException.class).hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM journal_entries").update())
                .isInstanceOf(DataAccessException.class).hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_events").update())
                .isInstanceOf(DataAccessException.class).hasMessageContaining("append-only");
    }

    private UUID userId(TestUser user) {
        return jdbc.sql("SELECT id FROM users WHERE email = :email").param("email", user.email()).query(UUID.class).single();
    }
}
