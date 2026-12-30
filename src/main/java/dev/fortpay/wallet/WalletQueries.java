package dev.fortpay.wallet;

import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import dev.fortpay.common.ApiException;
import dev.fortpay.ledger.LedgerRepository;
import dev.fortpay.wallet.WalletDtos.Activity;
import dev.fortpay.wallet.WalletDtos.WalletView;

/**
 * Read-only views of a wallet: balance and recent activity. Kept apart from the services that move money
 * (a light form of CQRS: reads and writes don't share code, so each stays simple).
 * IDOR protection: the wallet is always found from the logged-in user's id, never from a URL parameter.
 */
@Service
public class WalletQueries {

    private static final String CURRENCY = "INR";
    private static final int MAX_ITEMS = 100;

    private final JdbcClient jdbc;
    private final LedgerRepository ledger;

    public WalletQueries(JdbcClient jdbc, LedgerRepository ledger) {
        this.jdbc = jdbc;
        this.ledger = ledger;
    }

    @Transactional(readOnly = true)
    public WalletView view(UUID userId, int limit) {
        UUID walletId = walletOf(userId);
        return new WalletView(ledger.balanceOf(walletId), CURRENCY, recent(walletId, Math.clamp(limit, 1, MAX_ITEMS)));
    }

    /** Part 8 (DPDP export): every movement of the user's wallet, newest first, with no page limit. */
    @Transactional(readOnly = true)
    public List<Activity> fullHistory(UUID userId) {
        return recent(walletOf(userId), Integer.MAX_VALUE);
    }

    UUID walletOf(UUID userId) {
        return ledger.walletIdOf(userId).orElseThrow(() -> ApiException.notFound("wallet_not_found", "Wallet not found"));
    }

    /** My posting + the other leg of the same entry tells us who the money came from or went to. */
    private List<Activity> recent(UUID walletId, int limit) {
        return jdbc.sql("""
                SELECT e.id AS entry_id, e.kind, p.delta_paise, cu.email AS counterparty_email, e.note, e.created_at
                FROM postings p
                JOIN journal_entries e ON e.id = p.entry_id
                LEFT JOIN postings op ON op.entry_id = p.entry_id AND op.account_id <> p.account_id
                LEFT JOIN accounts oa ON oa.id = op.account_id
                LEFT JOIN users cu ON cu.id = oa.user_id
                WHERE p.account_id = :wallet
                ORDER BY p.id DESC
                LIMIT :limit
                """)
                .param("wallet", walletId)
                .param("limit", limit)
                .query(Activity.class)
                .list();
    }
}
