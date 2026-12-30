package dev.fortpay.ledger;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * SQL for accounts, journal_entries and postings.
 * Fits in: only LedgerService (writes) and the wallet read-side use it.
 */
@Repository
public class LedgerRepository {

    /** FortPay's own clearing account, created by the V1 migration with this fixed id. */
    public static final UUID GATEWAY_CLEARING_ACCOUNT = UUID.fromString("00000000-0000-0000-0000-000000000001");

    record LockedAccount(UUID id, AccountKind kind, long balancePaise) {
    }

    private final JdbcClient jdbc;

    public LedgerRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public UUID createWallet(UUID userId, OffsetDateTime now) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO accounts (id, user_id, kind, created_at) VALUES (:id, :user, 'USER_WALLET', :now)")
                .param("id", id)
                .param("user", userId)
                .param("now", now)
                .update();
        return id;
    }

    public Optional<UUID> walletIdOf(UUID userId) {
        return jdbc.sql("SELECT id FROM accounts WHERE user_id = :user AND kind = 'USER_WALLET'")
                .param("user", userId)
                .query(UUID.class)
                .optional();
    }

    public long balanceOf(UUID accountId) {
        return jdbc.sql("SELECT balance_paise FROM accounts WHERE id = :id").param("id", accountId)
                .query(Long.class).single();
    }

    /**
     * Locks the accounts (SELECT ... FOR UPDATE) in id order. Always locking in the same order means two
     * opposite transfers (A->B and B->A at the same moment) can't each hold one lock and wait forever
     * for the other: that would be a deadlock.
     */
    List<LockedAccount> lockInIdOrder(List<UUID> accountIds) {
        return jdbc.sql("""
                SELECT id, kind, balance_paise FROM accounts
                WHERE id IN (:ids) ORDER BY id FOR UPDATE
                """)
                .param("ids", accountIds)
                .query(LockedAccount.class)
                .list();
    }

    void insertEntry(UUID entryId, EntryRequest request, OffsetDateTime now) {
        jdbc.sql("""
                INSERT INTO journal_entries (id, kind, initiated_by, related_entry_id, amount_paise, note, created_at)
                VALUES (:id, :kind, :by, :related, :amount, :note, :now)
                """)
                .param("id", entryId)
                .param("kind", request.kind().name())
                .param("by", request.initiatedBy())
                .param("related", request.relatedEntryId())
                .param("amount", request.amountPaise())
                .param("note", request.note())
                .param("now", now)
                .update();
    }

    void insertPosting(UUID entryId, UUID accountId, long deltaPaise, OffsetDateTime now) {
        jdbc.sql("INSERT INTO postings (entry_id, account_id, delta_paise, created_at) VALUES (:entry, :account, :delta, :now)")
                .param("entry", entryId)
                .param("account", accountId)
                .param("delta", deltaPaise)
                .param("now", now)
                .update();
    }

    void addToBalance(UUID accountId, long deltaPaise) {
        jdbc.sql("UPDATE accounts SET balance_paise = balance_paise + :delta WHERE id = :id")
                .param("delta", deltaPaise)
                .param("id", accountId)
                .update();
    }
}
