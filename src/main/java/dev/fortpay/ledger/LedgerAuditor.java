package dev.fortpay.ledger;

import java.util.ArrayList;
import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Checks the three ledger invariants and lists anything broken (an empty list = healthy):
 * 1. every journal entry's postings sum to zero;
 * 2. every account's cached balance equals the sum of its postings;
 * 3. all balances together sum to zero (a "trial balance").
 * Fits in: tests call it after every money flow and after the concurrency stress test. In production
 * it would run nightly and page someone if the list is not empty (Module 5).
 */
@Service
public class LedgerAuditor {

    private final JdbcClient jdbc;

    public LedgerAuditor(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(readOnly = true)
    public List<String> findProblems() {
        List<String> problems = new ArrayList<>();
        jdbc.sql("SELECT entry_id FROM postings GROUP BY entry_id HAVING SUM(delta_paise) <> 0")
                .query(String.class).list()
                .forEach(id -> problems.add("unbalanced entry " + id));
        jdbc.sql("""
                SELECT a.id FROM accounts a LEFT JOIN postings p ON p.account_id = a.id
                GROUP BY a.id, a.balance_paise HAVING a.balance_paise <> COALESCE(SUM(p.delta_paise), 0)
                """)
                .query(String.class).list()
                .forEach(id -> problems.add("cached balance differs from postings for account " + id));
        long total = jdbc.sql("SELECT COALESCE(SUM(balance_paise), 0) FROM accounts").query(Long.class).single();
        if (total != 0) {
            problems.add("trial balance is " + total + " paise, expected 0");
        }
        return problems;
    }
}
